// 在仓库根目录运行 node scripts/test-ops-ui.cjs，需要 Playwright 和 Edge。
// 拦截全部请求，仅使用合成状态。无需启动 SDK 或驱动。
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const {chromium} = require("playwright");
const html = fs.readFileSync("crates/app/client/src/ops.html", "utf8");
const errors = [];
let count = 4000, generation = 1, tick = 0, failure = false, hold = false, waiting;
const stamp = 1700000000000;
let revision=7, users=[], rejectSave=false;
function ruleView(){
    return {generation,edit:revision,game:"testgame",area:"hk",rule_version:"18446744073709551615",revision:"fixture",
        online:[{protocol:"tcp",process:"curl.exe",action:"direct"}],users,hits:[]};
}
function snapshot() {
    const rows = [];
    for (let id = count; id > 0; id--) {
        rows.push({id, process: id === 10 ? "curl.exe" : id === 3 ? "" : "game.exe", protocol: id === 1 ? "DNS" : "TCP",
            local:"127.0.0.1:4321",remote:"192.0.2.1:443",action:"直连",rule:"默认动作",up:tick,down:0,state:"已判路"});
    }
    return {sampled_at_unix_ms:stamp+tick, uptime_ms:tick*1500, state:{session:"ready",driver:"running"},
        game_rules:ruleView(),traffic:{generation,rows,rules:[],missed:9},control_diagnostics:{schema_version:1,records:[],capacity:128,evicted_total:0,write_errors_total:0}};
}
async function respond(route) {
    const path = new URL(route.request().url()).pathname;
    if (path === "/") return route.fulfill({contentType:"text/html; charset=utf-8",body:html});
    if(path==="/api/game-rules" && route.request().method()==="POST"){
        const payload=JSON.parse(route.request().postData());
        assert.equal(payload.generation,generation);
        assert.equal(payload.edit,revision);
        assert.deepEqual(Object.keys(payload).sort(),["edit","generation","users"]);
        if(rejectSave)return route.fulfill({status:409,body:"conflict"});
        users=payload.users;revision++;
        return route.fulfill({json:ruleView()});
    }
    if (path !== "/api/status") return route.fulfill({status:404});
    tick++;
    if (hold) {waiting = route;return;}
    if (failure) return route.fulfill({status:503,body:"unavailable"});
    return route.fulfill({json:snapshot()});
}
function recordError(error) {errors.push(error.message);}
async function settled(page) {
    await page.waitForFunction(function ready(){return !pending && traffic!==null});
}
async function once(page) {
    await page.click("#once");
    await settled(page);
}
async function testRules(page){
    await page.click('#rows tr[data-id="10"]',{button:"right"});
    await page.click('[data-decision="block"]');
    assert.equal(await page.inputValue("#exe"),"curl.exe");
    assert.equal(await page.inputValue("#ip"),"");
    assert.equal(await page.inputValue("#port"),"");
    assert.equal(await page.inputValue("#proto"),"");
    await page.selectOption("#proto","TCP");
    assert.equal(await page.inputValue("#decision"),"block");
    await page.click("#addDraft");
    assert.match(await page.innerText("#ruleScope"),/18446744073709551615/);
    assert.match(await page.locator("#ruleRows tr").first().innerText(),/首部.*curl\.exe.*阻断/);
    assert.equal(users.length,0);
    await once(page);
    assert.equal(await page.locator("#ruleRows tr").count(),2);
    rejectSave=true;
    await page.click("#saveRules");
    await page.waitForSelector("#saveNote:has-text('conflict')");
    assert.equal(users.length,0);
    rejectSave=false;
    await page.click("#saveRules");
    await page.waitForSelector("#saveNote:has-text('已保存')");
    assert.equal(users[0].action,"block");
    assert.ok(!("remote" in users[0])&&!("dst_port" in users[0])&&!("dst_ip" in users[0]));
    await page.click('[data-operation="edit"]');
    await page.selectOption("#decision","proxy");
    await page.selectOption("#position","tail");
    await page.click("#addDraft");
    assert.match(await page.locator("#ruleRows tr").last().innerText(),/尾部.*代理/);
    await page.click('[data-operation="toggle"]');
    assert.match(await page.innerText("#ruleRows"),/已禁用/);
    await page.click('[data-operation="remove"]');
    await page.click("#newRule");
    await page.fill("#exe","curl.exe");
    await page.selectOption("#proto","UDP");
    await page.fill("#ip","127.0.0.1");
    await page.fill("#port","80");
    await page.selectOption("#decision","direct");
    await page.click("#addDraft");
    assert.match(await page.innerText("#editError"),/回环/);
    await page.fill("#ip","192.0.2.1");
    await page.click("#addDraft");
    assert.match(await page.locator("#ruleRows tr").first().innerText(),/直连/);
    revision++;
    await once(page);
    assert.ok(await page.isDisabled("#saveRules"));
    await page.click("#discard");
    await page.click('[data-operation="remove"]');
    await page.click("#saveRules");
    await page.waitForSelector("#saveNote:has-text('已保存')");
    assert.equal(users.length,0);
    await page.click('[data-page="connections"]');
}
async function test(page) {
    await page.route("**/*",respond);
    page.on("pageerror",recordError);
    await page.goto("http://127.0.0.1:18080/#fixture");
    await settled(page);
    await page.click("#pause");
    assert.equal(await page.locator("#rows tr").count(),4000);
    await page.click('#rows tr[data-id="10"]');
    assert.ok(await page.isVisible("#addProxy"));
    await testRules(page);
    assert.equal(await page.innerText("#unknown"),"1");
    assert.equal(await page.innerText("#missed"),"9");
    assert.equal(await page.locator("#modal").count(),0);
    await page.click("#addProxy");
    assert.ok(await page.isVisible("#rules"));
    assert.ok(await page.isVisible("#editor"));
    assert.equal(await page.inputValue("#exe"),"curl.exe");
    assert.equal(await page.inputValue("#decision"),"proxy");
    assert.equal(await page.inputValue("#domain"),"");
    assert.equal(await page.inputValue("#proto"),"");
    await page.selectOption("#proto","TCP");
    await page.fill("#port","443");
    await page.fill("#ip","192.0.2.1");
    await page.fill("#domain","*.example.test");
    await page.click("#addDraft");
    assert.match(await page.innerText("#editError"),/后缀/);
    await page.fill("#domain","example.test");
    await page.click("#addDraft");
    await page.click("#saveRules");
    await page.waitForSelector("#saveNote:has-text('已保存')");
    assert.equal(users[0].dst_ip,"192.0.2.1");
    assert.equal(users[0].dst_port,443);
    assert.equal(users[0].domain_suffix,"example.test");
    await page.click('[data-operation="edit"]');
    assert.equal(await page.inputValue("#domain"),"example.test");
    await page.click("#editCancel");
    await page.click('[data-page="connections"]');
    const y = await page.evaluate(function move(){
        window.original=document.querySelector("tr.selected");
        const list=document.querySelector("#list");
        list.scrollTop=30000;
        return list.scrollTop;
    });
    assert.ok(y>0);
    count=4096;
    await once(page);
    assert.equal(await page.locator("#rows tr").count(),4096);
    assert.equal(await page.evaluate(function position(){return document.querySelector("#list").scrollTop}),y);
    assert.ok(await page.evaluate(function retained(){return window.original===document.querySelector("tr.selected")}));
    assert.ok(await page.evaluate(function header(){
        const table=document.querySelector("#list");
        return Math.abs(table.querySelector("th").getBoundingClientRect().top-table.getBoundingClientRect().top)<2;
    }));
    await page.check("#follow");
    assert.ok(await page.evaluate(function bottom(){
        const list=document.querySelector("#list");
        return list.scrollHeight-list.clientHeight-list.scrollTop<2;
    }));
    await page.fill("#search","curl.exe");
    await page.click("#rows tr");
    assert.equal(await page.isChecked("#follow"),false);
    assert.equal(await page.locator("#rows tr").count(),1);
    const download = page.waitForEvent("download");
    await page.click("#exportTraffic");
    const file=await download;
    const report=JSON.parse(fs.readFileSync(await file.path(),"utf8"));
    assert.equal(report.total,4096);
    assert.equal(report.rows.length,1);
    assert.equal(report.rows[0].id,10);
    assert.doesNotMatch(JSON.stringify(report),/127\.0\.0\.1|fixture|control_diagnostics/);
    await file.delete();
    await page.click('[data-page="diagnosis"]');
    assert.ok(await page.isVisible("#exportControl"));
    await page.click('[data-page="rules"]');
    assert.match(await page.innerText("#rulesNote"),/32/);
    await page.click('[data-page="system"]');
    assert.match(await page.innerText("#metrics"),/ready/);
    await page.click('[data-page="connections"]');
    await page.keyboard.press("Escape");
    assert.ok(await page.isHidden("#drawer"));
    await page.setViewportSize({width:390,height:844});
    await page.click("#rows tr");
    const box=await page.locator("#addProxy").boundingBox();
    assert.ok(box.x>=0 && box.x+box.width<=390 && box.y+box.height<=844);
    await page.click("#close");
    await page.setViewportSize({width:1440,height:900});
    await page.fill("#search","");
    await page.click('#rows tr[data-id="1"]');
    assert.ok(await page.isDisabled("#addProxy"));
    await page.click('#rows tr[data-id="10"]');
    failure=true;
    await once(page);
    assert.ok(await page.isDisabled("#addProxy"));
    assert.match(await page.innerText("#status"),/采样中断/);
    failure=false;
    await once(page);
    await page.click("#addProxy");
    generation++;
    await onceAfterDialog(page);
    assert.ok(await page.isHidden("#drawer"));
    assert.ok(await page.isHidden("#editor"));
    await page.click('[data-page="connections"]');
    count=4097;
    await once(page);
    assert.match(await page.innerText("#status"),/超出限制/);
    count=2;
    hold=true;
    const request=page.waitForRequest("**/api/status");
    await page.click("#pause");
    await request;
    await page.click("#pause");
    assert.ok(waiting);
    hold=false;
    await waiting.fulfill({json:snapshot()});
    await settled(page);
    assert.equal(await page.locator("#rows tr").count(),4096);
    await page.click("#pause");
    await settled(page);
    assert.equal(await page.locator("#rows tr").count(),2);
    await page.click("#pause");
    await page.selectOption("#action","阻断");
    assert.ok(await page.isDisabled("#exportTraffic"));
    await page.selectOption("#action","全部动作");
    await page.selectOption("#protocol","DNS");
    assert.equal(await page.locator("#rows tr").count(),1);
    assert.deepEqual(errors,[]);
}
async function onceAfterDialog(page) {
    // 模拟预览期间定时采样发现会话换代。
    await page.evaluate(async function sampleAgain(){await refresh()});
}
async function main(){
    const browser=await chromium.launch({channel:"msedge",headless:true});
    try{
        const page=await browser.newPage({viewport:{width:1440,height:900}});
        page.setDefaultTimeout(10000);
        await test(page);
        console.log("ops-ui P0 + P1 passed");
    }finally{await browser.close()}
}
function failed(error){console.error(error,errors);process.exitCode=1}
main().catch(failed);
