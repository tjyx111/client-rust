# Windows x64 SDK 杩愯閫昏緫涓庢簮鐮佸闃?
鏈枃瀵瑰簲 2026-12-15 鐨勬湰鍦板伐浣滄爲锛堝熀纭€鎻愪氦 `92ba1a8`锛屽惈鏈彁浜や唬鐮侊級銆傛簮鐮侀摼鎺ヤ娇鐢ㄤ粨搴撶浉瀵硅矾寰勫拰琛屽彿锛屽彲鍦?VS Code 鐨?Markdown 棰勮涓偣鍑汇€傛瘡涓摼鎺ュ悓鏃舵爣鍑哄嚱鏁版垨鍒嗘敮锛屼究浜庝唬鐮佺Щ鍔ㄥ悗鎸夊悕绉板畾浣嶃€?
## 鍙栨秷妗岄潰瀹㈡埛绔殑 UDP 闈欐€佺洰鐨勫湴鍧€杩囨护

闇€姹傚凡纭锛氬姞閫熸湡闂达紝鐢?SDK 瀵归┍鍔ㄤ氦浠樼殑娴侀噺鍒よ矾銆傛父鎴忔湇鍔″櫒鏇存崲 IP 鎴栫鍙ｆ椂锛屾柊娴佷篃搴旇繘鍏ュ悓涓€鏉″垽璺矾寰勩€傛帶鍒堕潰鎸夋父鎴忓拰鍖烘湇鎻愪緵瑙勫垯銆?
妗岄潰鍔犻€熻鐩栨湰鏈烘墍鏈夎繘绋嬬殑 IPv4 UDP 鏀跺彂锛屽寘鎷?DNS銆傞┍鍔ㄦ寜鍗忚浜や粯锛孲DK 鏍规嵁杩涚▼韬唤銆佹帶鍒堕潰瑙勫垯鍙婃湰浼氳瘽宸插涔犵殑 DNS 璁板綍澶勭悊鏂版祦锛屽凡鏈夋祦淇濇寔鍘熷垽瀹氥€係DK 鑷韩娴侀噺浼樺厛鏀捐浠ラ伩鍏嶉毀閬撻€掑綊銆傜獥鍙ｅ拰鍛戒护琛屽叡浜厤缃笌绛栫暐銆傛柊鍖呯渷鐣?`game_udp_targets`锛屾棫閰嶇疆鍙繚鐣欒瀛楁锛屽瓧娈靛€间笉鍙備笌鎹曡幏銆傝鍒欎笅杞芥垨鏍￠獙澶辫触鏃剁粓姝㈡湰娆″姞閫熷惎鍔ㄣ€?
Windows 鍙傝€冧负 xacc-route-sdk 鐨?`ff03d709d43db90cc2fe7bbedbfb3dd881e9064a`銆傚叾 `drivers/windows/netfilter/netfilter.go:216` 鎸夊崗璁強鍦板潃鏃忔敞鍐?UDP 杩囨护锛岀浜屼釜鍦板潃鏃忔敞鍐屽け璐ユ椂杩斿洖閿欒锛涘悓鏂囦欢绗?236 琛岃捣鎸夊涓?PID 浼樺厛鏀捐浠ラ槻閫掑綊銆傝鍙傝€冨悓鏃跺鐞?IPv6銆傚綋鍓?Rust 鍥炶皟鎸?IPv4 鍦板潃甯冨眬瑙ｇ爜锛屾墿澶у埌 IPv6 闇€瑕佸崟鐙‘瀹氳В鏋愬拰鍒よ矾琛屼负銆?
楠屾敹瑕嗙洊鏂版棫閰嶇疆銆侀┍鍔ㄨ鍒欓『搴忋€佸杩涚▼鍙婃棤杩涚▼鏉′欢鐨勮鍒欍€丏NS 浠?A 鍒囨崲鍒?B 鍚庢柊杩炴帴鐨勭洿杩?浠ｇ悊/闃绘柇銆丏NS 鏌ヨ瓒呮椂銆侀毀閬撻€掑綊銆侀槦鍒楁弧銆佸仠姝㈠強娉ㄥ唽澶辫触鍚庣殑娓呯悊銆傚鐢ㄧ幇鏈夊洖璋冮槦鍒椾笌韬唤瑙ｆ瀽鎵€鏈夎€咃紝鏍告煡瀹归噺涓婇檺鍜屽叏鏈鸿礋杞戒笅鐨勬嫆缁濋噺銆佸熬寤惰繜鍙?CPU銆?
## 鏀跺彂璺緞浠ｇ爜瀹￠槄

### 绗竴鐗堝彲閰嶇疆 DNS 涓婃父

鍔犻€熶細璇濆鎹曡幏鐨?IPv4 UDP/53 璇锋眰浣跨敤鍙厤缃殑 DNS 鐩殑绔偣锛岄粯璁ゅ€间负 `8.8.8.8:53`銆傛闈㈤厤缃嫙浣跨敤 `dns_upstream`锛岀己鐪佹椂娌跨敤榛樿鍊笺€傚洖鍖呭悜搴旂敤鍛堢幇鏈€鍒濊姹傜殑 DNS 绔偣銆傚叕缃?DNS 鍙兘鏃犳硶瑙ｆ瀽鍐呯綉鍩熷悕锛屼篃鍙兘涓哄浗鍐呯綉绔欒繑鍥炰笉鍚岀殑 CDN 鍦板潃銆?
鐜版湁瑙勫垯鍒嗗埆鏀寔鐩磋繛銆侀樆鏂拰鎸囧畾 resolver 鐨勪唬鐞嗗姩浣溿€傚緟纭畾鐩磋繛璇锋眰鐨勫嚭绔欒矾寰勫強鎺у埗闈?resolver 涓庢闈㈤厤缃殑浼樺厛绾у悗锛岄獙璇侀粯璁ゅ€笺€佹樉寮忛厤缃€佹棤鏁堝湴鍧€銆佹ā鎷熶笂娓告敹鍒拌姹傚拰鍘熷绔偣鍥炴姇銆?
### Windows 鏁版嵁闈㈡寜鏂瑰悜鍒嗙嚎绋嬶紙宸叉帴鍏?Windows 鍏ュ彛锛?
Windows 浼氳瘽绾跨▼鎵ц `run_uplink 鈫?poll_uplink_batch 鈫?poll_uplink`锛岀嫭绔嬬殑 `sdk-downlink` 绾跨▼鎵ц `run_downlink 鈫?UdpDownlink::poll`銆備袱涓柟鍚戜娇鐢ㄧ嫭绔嬬殑鍞ら啋浜嬩欢銆傛櫘閫氱洿杩炲洖鍖呴槦鍒楀閲忎负 64锛孌NS 鍥炲寘闃熷垪瀹归噺涓?128銆?
| 鏁版嵁闈㈢嚎绋?| 杈撳叆涓庤亴璐?|
|---|---|
| 涓婅 | 椹卞姩鍙戦€佸洖璋冩彁浜?UDP銆丏NS 璇锋眰鍜屼唬鐞?TCP 鍑虹珯鎶ユ枃銆備笂琛岀嚎绋嬫墽琛屾柊娴佸垽璺€佸凡鏈夊姩浣滆浆鍙戙€丏NS 璇锋眰鍒よ矾鍜岄毀閬撳彂閫侊紝鎷ユ湁鍙戦€佸簭鍙枫€傝繘绋嬫煡璇㈠湪韬唤宸ヤ綔绾跨▼瀹屾垚銆?|
| 涓嬭 | 涓嬭绾跨▼鍚屾椂绛夊緟闅ч亾 socket 鍙銆佺洿杩炲洖鍖呴槦鍒楀拰鍋滄浜嬩欢銆傚畠鐙崰闅ч亾璇诲彇锛屾牎楠屽苟鎭㈠ UDP/TCP锛屾牳瀵圭鐐瑰疄渚嬶紝澶勭悊 DNS 鍝嶅簲骞跺湪鍥炴姇鍓嶅彂甯冪紦瀛樸€傛帶鍒跺抚浜ょ粰浼氳瘽鎺у埗鐘舵€佹満銆傜洿杩?TCP 浠嶆部鐢ㄧ郴缁熷崗璁爤銆?|

涓婅鍦ㄩ毀閬?send 鍓嶇櫥璁扮鐐规槧灏勫拰 DNS 璇锋眰銆備唬鐞?UDP 鍙戦€佸け璐ユ椂杩斿洖閿欒锛屼繚鐣欒櫄鎷熺鍙ｃ€佸洖鎶曞厓鏁版嵁鍙婂湪閫?DNS 鐧昏銆備笅琛屽湪椹卞姩鍥炴姇鍓嶉噴鏀句細璇濋攣銆俆CP 娲诲姩鐘舵€佹寜杩炴帴鏇存柊锛屾鍦ㄥ洖鎶曠殑杩炴帴鎺ㄨ繜鍒颁笅杞洖鏀躲€備細璇濇帶鍒躲€佸湴鍧€鏄犲皠鍜?DNS 鐘舵€佷粛鏈夊叡鐢ㄤ簰鏂ラ攣锛岀珵浜夊拰鍙屽悜璐熻浇鎬ц兘寰呮祴銆傞€€鍑烘椂鍞ら啋骞?join 涓嬭绾跨▼锛岀劧鍚庢竻鐞嗛┍鍔ㄨ鍒欏拰鍙ユ焺銆?
鍥炲綊娴嬭瘯 `directions_progress_while_other_delivery_is_paused` 鐢ㄩ€氶亾鎺у埗鎵ц椤哄簭锛岃瀵熺湡瀹炲洖鐜妭鐐规敹鍒颁笂琛屽瘑鏂囷紝浠ュ強涓嬭閫傞厤鍣ㄦ敹鍒板洖澶嶃€傜湡瀹?NFAPI 鍙屽悜鍚炲悙銆侀槦鍒楁嫆缁濆拰 P95/P99 寰呴獙銆?
### UDP 涓婅鍏ュ彛璋冩暣锛堝緟瀹炵幇锛?
椹卞姩鍥炶皟鏍￠獙绔偣瀹炰緥鍜屾姤鏂囪竟鐣屽悗锛岀洰鐨勭鍙?53 鐨勬姤鏂囩洿鎺ヨ繘鍏?DNS 璇锋眰闃熷垪锛岄€愪釜鏌ヨ鍚嶅尮閰?DNS 瑙勫垯銆傚叾浣?UDP 鎸夋湰鍦?IP銆佺鍙ｅ拰鏈鎶ユ枃鐨勮繙绔?IP銆佺鍙ｆ煡娴佸姩浣滐紝鍗忚鍥哄畾涓?UDP锛岀鐐瑰疄渚嬮殧绂?socket 閲嶇敤銆傚懡涓姩浣滄椂浜ょ粰杞彂璺緞鎵ц鐩磋繛銆佷唬鐞嗘垨闃绘柇銆傛湭鍛戒腑鏃跺皢鎶ユ枃浜ょ粰鏅€?UDP 瑙勫垯闃熷垪銆傚悓娴佺獊鍙戝寘鍙互鍒嗗埆鍏ラ槦锛屽凡鍙戝竷鐨勬祦鍔ㄤ綔淇濇寔绮樻€с€?
杩涚▼鍚嶆槸瑙勫垯鍖归厤鐨勮緭鍏ャ€傛煡杩涚▼蹇呴』鍦ㄩ┍鍔ㄥ洖璋冨拰鏁版嵁闈箣澶栬繘琛屻€傚綋鍓嶅疄鐜颁粛鍦ㄤ笂杩板垎娴佸墠璋冪敤 `classify_endpoint`锛岃韩浠芥湭灏辩华鍙兘鍏堣繘鍏?`queue_unresolved`銆傛煡璇㈠け璐ュ悗浠ユ湭鐭ヨ繘绋嬬户缁尮閰嶏紝鍏蜂綋杩涚▼瑙勫垯璺宠繃锛岀渷鐣ヨ繘绋嬫垨鎸囧畾 `"process":"*"` 鐨勮鍒欏鎵€鏈夎繘绋嬬敓鏁堛€傝韩浠芥煡璇㈠皻鏈粨鏉熸椂浠嶄娇鐢ㄥ綋鍓嶇瓑寰呴槦鍒椼€傞獙鏀跺簲瑕嗙洊鍚屼竴 socket 澶氱洰鐨勫湴鍧€銆佸悓娴佺獊鍙戙€佽韩浠藉欢杩熴€丏NS 鐙珛鍒嗘祦鍙婄鐐归噸鐢ㄣ€?
| 鏂瑰悜 | 浠庨┍鍔ㄥ埌浼氳瘽鐨勮皟鐢ㄩ『搴?|
|---|---|
| UDP 涓婅 | `DriverDatagram::uplink` 鎸夌鐐瑰疄渚嬪彇寰楄繘绋嬭韩浠斤紱`submit_ordinary` 鏌ュ凡鏈夋祦鍔ㄤ綔锛宍poll_ordinary` 瀵规柊娴佸尮閰嶈鍒欏苟鍙戝竷鍔ㄤ綔锛宍dispatch_uplink` 鎵ц鐩磋繛銆侀樆鏂垨闅ч亾鍙戦€併€侱NS 璇锋眰鎸夐棶棰樺悕鍒よ矾銆?|
| UDP 涓嬭 | 椹卞姩鐩磋繛鍥炲寘杩涘叆 `UdpDownlink::direct_reply`銆傞毀閬撳洖鍖呯粡 `UdpDownlink::tunnel_reply` 瑙ｅ瘑銆佹牎楠屽苟鎭㈠娴侊紱`prepare_udp_reply` 鍙栧洖涓婅淇濆瓨鐨勫厓鏁版嵁锛宍DriverDelivery::receive_udp` 鍥炴姇銆傛闈?DNS 鍥炲鍦ㄥ洖鎶曞墠瀛︿範銆?|
| TCP 涓婅 | 杩炴帴璇锋眰鍏堢敱 `ManagedTcp::decide` 鎸夊疄闄呰繘绋嬪悕鍜岀洰鐨勭鐐瑰垽璺€備唬鐞嗘祦鐨?IP 鍥炶皟澶嶅埗涓€娆″叆闃燂紱`forward_captured_packet` 鎸変袱绔湴鍧€鏌ヨ娲诲姩杩炴帴锛沗send_tcp_datagram` 鏀瑰啓婧愮鐐瑰苟鍙戦€侊紝澶辫触鏃跺鐞嗘湰娆″缓绔嬬殑鏄犲皠銆?|
| TCP 涓嬭 | `read_tunnel_packet` 璇嗗埆 TCP锛宍receive_tcp_packet` 鏍￠獙鏍￠獙鍜屽強瀵圭锛屾寜铏氭嫙绔彛鎭㈠搴旂敤鐩殑绔偣銆俙DriverDelivery::receive_tcp` 璋冪敤 `TcpReceive::receive` 鍥炴姇锛屾垚鍔熷悗鏇存柊娲诲姩鐘舵€併€?|

## 浠庣偣鍑诲姞閫熷埌杩炰笂涓婅溅鐐?
鏈疆纭鐨勪氦浜掔害鏉熸槸鐢ㄦ埛鍙互鍏堝缓绔嬮毀閬撱€佺◢鍚庡啀鍚姩娓告垙銆傜獥鍙ｅ湪鑺傜偣璁よ瘉鍚庢樉绀烘鍦ㄥ惎鐢ㄥ姞閫燂紝鎹曡幏瑙勫垯瀹夎銆丏NS 鍒锋柊鍜屼笅琛岀嚎绋嬪氨缁悗鏄剧ず鍔犻€熸垚鍔熴€傜▼搴忕骇閰嶇疆璐熻矗鎺у埗闈€侀┍鍔ㄤ笌璇婃柇銆傜敤鎴烽€夋嫨娓告垙锛屽啀浠庢帶鍒堕潰鐩綍閫夋嫨鍖烘湇銆傚搴旇鍒欎笅杞姐€佸搷搴旇寖鍥存牎楠屽拰绛剧エ鍏辩敤璇ラ€夋嫨銆傛洿鎹㈡父鎴忓悗涓㈠純鏃у尯鏈嶇洰褰曞強杩熷埌缁撴灉銆傜晫闈㈡敮鎸侀殢绋嬪簭鍒嗗彂鐨勯粯璁ゆ父鎴忓拰杈撳叆娓告垙 ID銆傛棫 Host-Only 鍦板潃鐗瑰垽鏇捐姹傜壒瀹氬疄楠屾帶鍒堕潰鍙兘绛惧彂鍚屾満鑺傜偣锛涙湰杞Щ闄や簡杩欐潯鍥哄畾鎷撴墤绾︽潫銆傜幇鏈?v0.3 绾垮崗璁粛鎸夎妭鐐瑰簲绛旂‘璁ゆ湰杞璇併€?
鈥滀笂杞︾偣鈥濆湪鏈疄鐜颁腑瀵瑰簲绛剧エ鍝嶅簲閲岀殑 `node_endpoint`锛屽嵆瀹㈡埛绔彂閫?VPN 鏁版嵁鎶ョ殑杩滅 IPv4 鍦板潃鍜?UDP 绔彛銆傚尯鏈嶄笅鎷夋鏄剧ず鎺у埗闈㈢殑鍖烘湇鏍囩銆傜绁ㄥ搷搴旀彁渚涘疄闄呭垎閰嶇殑 `node_id`銆乁DP 绔偣鍜屼細璇濊櫄鎷?IP `peer_ip`銆傞┍鍔ㄤ紭鍏堟斁琛?SDK 鑷韩杩涚▼鐨勬祦閲忥紝浠ラ伩鍏嶉毀閬撳洖鐜€?[绾胯矾瀛楁 路 control_plane.rs:242](../crates/app/client/src/control_plane.rs#L242) 路 [绛剧エ鍝嶅簲瀛楁 路 control_plane.rs:420](../crates/app/client/src/control_plane.rs#L420) 路 [绔偣浼犲叆 dial 路 native_udp.rs:310](../crates/app/client/src/native_udp.rs#L310)

| 瑕佺‘璁ょ殑浜嬪疄 | 鍦ㄨ皟璇曞櫒閲岃瀵熶粈涔?| 婧愮爜鏂偣 |
| --- | --- | --- |
| 鐢ㄦ埛閫変簡鍝釜鍖烘湇 | 鎸夐挳 ID 102锛屾牳瀵逛笅鎷夋绱㈠紩銆佸尯鏈?ID 鍜岄€夊畾鐨勬父鎴忚矾寰?| [Window::action 路 gui.rs:306](../crates/app/client/src/gui.rs#L306) |
| 鏈嶅姟绔疄闄呯粰浜嗗摢涓笂杞︾偣 | `POST /v1/sessions` 鐨勫搷搴旇В鏋愪负 `V02Issued`锛屽彇 `node_endpoint` | [issue 路 control_plane.rs:461](../crates/app/client/src/control_plane.rs#L461) 路 [peer 路 native_udp.rs:306](../crates/app/client/src/native_udp.rs#L306) |
| UDP socket 鎸囧悜鍝噷 | 鏈樉寮忕粦瀹氱殑 IPv4 UDP socket 瀵逛笂杞︾偣鎵ц `connect`锛岀敱绯荤粺閫夋湰鍦扮鐐广€傛鏃惰繕瑕佺瓑寰呭崗璁璇?| [dial_v02 路 native_udp.rs:317](../crates/app/client/src/native_udp.rs#L317) |
| 涓婅溅鐐逛綍鏃剁‘璁や細璇?| 鏀跺埌鑳借В鐮佺殑 `AUTH_OK`锛岃姹?ID 绛変簬鏈疆 ID 涓斾粛鍦ㄦ埅姝㈡椂闂村唴锛屽啓鍏?`admitted = true` | [璁よ瘉鎺ユ敹寰幆 路 native_udp.rs:341](../crates/app/client/src/native_udp.rs#L341) 路 [on_control 路 vpn_v02.rs:282](../crates/foundation/core/src/vpn_v02.rs#L282) |
| 浣曟椂鍙互鍚姩娓告垙 | 椹卞姩瑙勫垯瀹夎鎴愬姛銆佺郴缁?DNS 缂撳瓨鍒锋柊鎴愬姛锛屽彂甯?`Phase::CaptureReady`锛屽厑璁稿綋鍓嶄細璇濆惎鍔ㄦ父鎴?| [prepare_gui_capture 路 native_udp.rs:1643](../crates/app/client/src/native_udp.rs#L1643) 路 [鍚姩娓告垙鎸夐挳 路 gui.rs:359](../crates/app/client/src/gui.rs#L359) |
| 浣曟椂鏄剧ず鍔犻€熸垚鍔?| 鍖归厤 AUTH_OK 鍚庡彂甯?`Connected`锛岀獥鍙ｆ樉绀鸿妭鐐瑰凡杩炴帴銆佹鍦ㄥ惎鐢ㄥ姞閫熴€備笅琛岀嚎绋嬪垱寤哄苟鍙戝竷 `CaptureReady` 鍚庢樉绀哄姞閫熸垚鍔熴€?| [璁よ瘉瀹屾垚](../crates/app/client/src/native_udp.rs#L371) 路 [绐楀彛鏇存柊](../crates/app/client/src/gui.rs#L435) |

```mermaid
sequenceDiagram
    actor U as 鐢ㄦ埛
    participant W as Windows 绐楀彛
    participant S as 浼氳瘽绾跨▼
    participant C as HTTPS 鎺у埗闈?    participant N as UDP 涓婅溅鐐?    participant D as 鏈満 NFAPI
    U->>W: 鐧诲綍
    W->>C: 鐧诲綍绾跨▼璇锋眰璐﹀彿浠ょ墝涓庡尯鏈嶇洰褰?    C-->>W: Bearer銆佸尯鏈嶆爣绛句笌鍖烘湇 ID
    U->>W: 閫夌嚎骞剁偣鍑诲姞閫?    W->>S: node_id銆佷护鐗屻€佹父鎴忚矾寰勩€侀厤缃?    S->>C: 涓嬭浇鎵€閫夋父鎴忓拰鍖烘湇鐨勮鍒欙紝鍐嶈鎺у埗闈㈠垎閰嶈妭鐐瑰苟绛剧エ
    C-->>S: node_endpoint銆乸eer_ip銆乻ession_id銆佺エ鎹?    S->>N: UDP connect 鍚庡彂閫?AUTH
    N-->>S: AUTH_OK 鍖归厤鏈疆璇锋眰
    S-->>W: 闅ч亾璁よ瘉瀹屾垚锛屽凡鍔犻€?    S->>D: 娉ㄥ唽椹卞姩銆佸垵濮嬪寲鍥炶皟銆佸畨瑁呰鍒?    S-->>W: 鎹曡幏灏辩华锛屽彲鍚姩娓告垙
    D-->>S: 娓告垙娴侀噺鍥炶皟
    S->>N: 鍛戒腑浠ｇ悊瑙勫垯鏃跺彂閫?DATA
```

鏃у畨瑁呰縼绉绘椂鎶婂悓鐩綍鐨?`cs2-client.json` 鏀瑰悕涓?`sdk-client.json`锛屼繚鐣欐帶鍒堕潰銆侀┍鍔ㄨ矾寰勫拰 trace 閰嶇疆銆傛父鎴忓彲鎵ц璺緞鎸夋父鎴?ID 鍗曠嫭淇濆瓨銆傚垵濮嬫父鎴忋€佸尯鏈嶅強 Steam 鍚姩淇℃伅鏉ヨ嚜[棰勭疆娓告垙鏁版嵁](../crates/app/client/default-game.json)銆?
## 控制面判定登录有效性

2026-12-25 确认。登录响应仍要求 access_token 和整数 expires_at，保留 DPAPI 缓存格式。时间戳只用于兼容，SDK 不按本机时间拒绝登录、清除记录或停止心跳。启动先读取并检查缓存结构，通过 GET /v1/games 验证，完整目录验证成功后才恢复登录并启动心跳。POST /v1/sdk/heartbeat 仍首次立即发送、随后每 10 秒发送，204 空响应继续使用原凭据，无刷新接口。VPN 签票和节点认证不变。

仅明确的 401 session_invalid 自动清除当前缓存。其他 401 拒绝使用当前会话并保留缓存供重新验证。网络、TLS、503 和无效目录响应不恢复登录也不删缓存，用户可以重试。主动切换账号仍清除缓存。心跳 401 请求停止加速，窗口在当前任务结束后消费所属心跳的拒绝结果，避免旧任务写回。心跳所有权随账号销毁，退出等待线程完成。回归覆盖旧时间戳、503 和断链重试、401 分类、204 续用及退出清理。

本地复用 login_cache.rs、gui.rs、control_plane/heartbeat.rs。只读检索 xacc-route-sdk 11292397、xacc-route-sdk2 59d76b90、gxsdn2 d139ff6、client-cpp b7e5427 未发现匹配的 session_invalid 和 /v1/games 契约，以本次确认的控制面接口为准。

## 控制面请求诊断

2026-12-25 SDK 侧。登录、游戏、区服、规则、签票与心跳按请求记录接口、受限的游戏和区服、时间、耗时、结果、HTTP 状态、业务码及双端请求 ID。仅识别安全的字段错误原因，不记录凭据、任意服务端文本、请求体、响应体、完整 URL、设备或会话标识。GUI 失败提示保留原分类，附加阶段和错误码。HTTP 错误串保留原有字段顺序，旧目录错误使用的 lines 阶段在诊断记录中细分。

控制面线程拥有单次请求记录，完成时发布到进程内最近 128 条的有界队列。复用 18080 的 /api/status 鉴权与采样，control_diagnostics 包含按时间排列的记录、淘汰和写入错误计数。网页只导出该部分，停止进程后内存清空。用户本地目录 logs 保存两份各 1 MiB 的 JSONL 文件。日志失败可见且不更改请求结果，无数据面 I/O 或新线程。验证覆盖 HTTP 400、网络错误、畸形响应、脱敏、容量、轮转、落盘故障和未授权访问。

参考 xacc-route-sdk 11292397ced041c84c6ab5b7e092952c33ca4f71 的 _cmd/_tun2socks/main.go:172 用 Go lumberjack 轮转。xacc-route-sdk2 7fb2467、gxsdn2 d139ff6 和 client-cpp b7e5427 未发现同格式实现。复用本仓库 serde_json 和标准库文件操作，固定双文件，不引入通用日志运行时。

## 本机运维访问凭据

保留 18080、回环 Host 和 Bearer 校验。构建按已知路径检查可选的 vpn-config/sdk/ops-password.txt，不在源码和 Git 中保存口令。已配给时沿用本机口令，格式非法则拒绝启动运维服务，不影响 SDK 主流程。未配给时由系统随机源为本次进程生成令牌，客户端工具提供访问地址。服务停止后旧的随机令牌失效。登录、签票、VPN 和控制面构建输入均不变。

## 运维台连接列表 P0

2026-12-25 确认。沿用 ops.rs 的回环地址、Host、Bearer、状态快照与临时代理接口，页面负责交互，不改变采集、判路、已有流和驱动。参考 xacc-route-sdk 11292397ced041c84c6ab5b7e092952c33ca4f71 dev/conns/index.html:1091、1210 的详情入口和 xacc-route-sdk2 59d76b90f18de710359a7225e13f1f9df9e78c49 crates/observability/debug-web/src/assets/conns/index.html:146–184 的独立详情，改为固定侧栏，窄屏覆盖显示。gxsdn2、client-cpp 未找到可直接复用的网页。沿用本仓库 ops.html 的鉴权与诊断导出。

单页面持有一份连接快照（最多 4096 行）、32 条临时规则和一个选中详情。按代次与记录 ID 增量更新，保持滚动位置，换代关闭预览并清空选择。暂停冻结页面，单次刷新可用，恢复立即重新采样。自动跟随默认关闭。5 秒超时，单个采样在途，过期响应丢弃，失败保留上次数据并禁用提交。导出当前筛选结果，最多 4 MiB，包含进程名与目标端点供本机分析，省略本地地址、身份、令牌、载荷及控制面诊断。关闭页面释放计时器与请求，下载后释放对象 URL。连接列表、会话规则、诊断、状态分栏。右键判路和中断已有流待单独确认。浏览器回归见 scripts/test-ops-ui.cjs，覆盖容量、刷新竞争、选择、筛选、换代、失败和导出。回退可重新使用原页面，无存储迁移。

## 手动规则持久化

2026-12-25 规则表单调整。连接详情和右键直接进入游戏规则编辑，不再显示临时代理预览，保留原 API 兼容。新建时预填进程，手选 TCP 或 UDP；目标 IPv4、端口、域名后缀可选，非空条件同时匹配。沿用 udp_policy.rs 的域名校验与标签边界，以及 udp_host.rs 的有界 DNS 关联。无关联时域名条件不命中。旧 remote 精确端点保持约束，混用新旧字段拒绝。保留回环、UDP DNS、隧道和捕获范围排除。每次仅在新流读取当前快照，最多 32 条用户规则，域名匹配复用现有缓存，无新增 DNS 查询。单次编辑体限制 32 KiB，文件 64 KiB，失败不替换，旧客户端不能读取扩展条件，回退前需保留规则文件。遗漏计数统计判路和字节观测未记录的事件，未知进程单独按记录统计。

2026-12-25 P1 初版（表单与目标条件按上文更新）。阻断、直连、代理、禁用和删除只影响新 TCP 连接和首次判路的 UDP 流。已有流不重判、不主动断开。右键按具体进程、协议、目标 IPv4 和端口预填，默认首部，保存前可调整。参考 xacc-route-sdk 11292397ced041c84c6ab5b7e092952c33ca4f71 dev/conns/index.html:1966–1982、xacc-route-sdk2 59d76b90f18de710359a7225e13f1f9df9e78c49 crates/observability/debug-web/src/assets/conns/index.html:3008–3014 的表单入口。gxsdn2 和 client-cpp 未发现能复用的游戏规则编辑器。沿用本项目 native_udp/tcp.rs:514、udp_host.rs:735 的新连接判路。原临时代理入口仍保留，持久化规则命中优先于临时代理。

本机控制台单次提交最多 32 条用户规则，线上组保持只读，服务端用会话代次与编辑序号绑定线上组。控制面读本地文件后仍请求游戏规则比较版本，因为游戏列表不提供版本。控制面拒绝或网络失败不绕过验证。文件按来源、账号摘要与游戏隔离，上限 64 KiB。落盘失败保留原快照。复用已有原子写入，使用 arc-swap 1.9.2（MIT/Apache-2.0）在判路时读取有界不可变列表，避免读锁竞争使规则失效。仅新增流扫描最多 32 条，计数独立，旧快照由读者退出后回收。回退可移除快照接入并保留本地文件。验证覆盖规则排序、容量、换代、跨版本、写入失败、旧流行为与页面交互。

设计 v3，2026-12-25。18080 的添加页面显示当前游戏、区服、线上 revision 和完整有序列表，包括已加载的线上规则与用户规则。手工填写或从连接生成时可选择首部或尾部，预览插入后的次序，保存前只修改草稿。首部插到第 1 条，尾部追加到最后一条。每次保存一次性提交整份配置，保留原线上 revision，不单独维护跨版本的用户覆盖表。

新流先匹配首部用户规则，再按线上规则匹配，最后匹配尾部用户规则。首部命中即执行，包括优先于线上阻断。线上组保持 udp_policy.rs:319–358 的目标规则优先、进程兜底行为，页面标明兜底。显式直连也是命中，只有未命中才继续到尾部，全部未命中才默认直连。各用户组按显示顺序首次命中生效。保留捕获范围、SDK 自身排除和现有流动作。现有 operations.rs:89–91 只允许直连改代理，需要在判路阶段区分显式直连与未命中。

沿用本机 Host 和 Bearer 校验。手动规则填写具体 exe 文件名（最多 255 字节）、TCP 或 UDP，可选单个单播 IPv4、1–65535 端口和域名后缀，动作可选代理、直连、阻断。排除回环、隧道自身和 DNS 改写。支持增删改、启停和本会话命中统计。控制面串行校验会话代次、本地编辑序号和完整列表，拒绝过期编辑。落盘后发布不可变快照，失败不更新内存或文件。数据面不读写磁盘。验收覆盖首尾冲突、显式直连、阻断、进程兜底、旧流、鉴权、并发保存、容量和写失败。
## SDK 鏋勫缓杈撳叆

浠撳簱鏍圭洰褰曚笅鐨?`vpn-config` 鐢辨瀯寤虹幆澧冮厤缁欍€傚彧璇诲彇涓嬪垪涓夐」锛岀姝㈤€掑綊鎵撳寘鐩綍銆佷娇鐢ㄧ鐞嗗憳韬唤鎴栬嚜鍔ㄧ敓鎴愭浛浠ｅ瘑閽ャ€?
| 鐩稿璺緞 | 鐢ㄩ€?| 鏋勫缓绾︽潫 |
|---|---|---|
| `ca/ca.pem` | 鎺у埗闈俊浠绘牴 | 闈炵┖锛屾渶澶?16 KiB |
| `sdk/sdk-identity.pem` | 瀹㈡埛绔瘉涔﹂摼鍙婄閽?| 闈炵┖锛屾渶澶?16 KiB |
| `vpn-keys/udp32.bin` | UDP v0.3 閫氫俊瀵嗛挜 | 鍘熷浜岃繘鍒讹紝鎭板ソ 32 瀛楄妭 |

涓荤▼搴忛€氳繃 `include_bytes!` 鐩存帴宓屽叆涓夐」杈撳叆锛孋argo 璺熻釜杩欎簺鏂囦欢鐨勫彉鏇淬€俇DP 杈撳叆鐢?`[u8; 32]` 鍦ㄧ紪璇戞湡绾︽潫闀垮害锛岀己澶辨垨闀垮害涓嶇鏃舵瀯寤哄け璐ワ紝涓嶈鍙栨棫鐨?Base64 鍓湰銆侾EM 澶у皬涓庤В鏋愭鏌ヤ粛鐢辨帶鍒堕潰瀹㈡埛绔湪鍒涘缓杩炴帴鏃舵墽琛屻€傚惎鍔ㄥ櫒涓嶆寔鏈夌浜屼唤鍑嵁銆備繚鐣欑幇鏈?TLS 韬唤瑙ｆ瀽銆佹湇鍔＄鏍￠獙鍜?UDP 璁よ瘉琛屼负銆傝繍琛屾椂涓嶈鍙栦笂杩拌矾寰勶紝杞崲浠讳竴鏉愭枡鍚庨』閲嶅缓銆傚祵鍏ョ殑绉侀挜鍜屽绉板瘑閽ュ彲浠庡埗鍝佷腑鎻愬彇锛屾簮鐮侀厤缁欑洰褰曘€佹瀯寤虹紦瀛樺強鍒跺搧鍧囬』闄愬埗璁块棶銆?
闅旂宸ヤ綔鍖轰娇鐢ㄥ悎鎴愯韩浠藉拰闅忔満 UDP 瀵嗛挜銆傛瀯寤哄洖褰掕鐩栧瘑閽ョ己澶便€?銆?1銆?2銆?3 瀛楄妭鍜屾崲閽ラ噸寤恒€傜湡瀹為毀閬撻獙鏀跺彟鐢ㄩ厤濂楁潗鏂欍€?
## 杩涚▼鍚姩涓庣櫥褰?
妗岄潰鎻愭潈鑼冨洿浠呴檺 Windows x64 鐨?`sdk-client.exe` 鍚姩鍣ㄣ€傚弻鍑诲拰妗岄潰蹇嵎鏂瑰紡鍏辩敤宓屽叆鐨?`requireAdministrator` 娓呭崟锛岀敱 Windows 鍐冲畾鏄惁鎻愮ず UAC銆傚彇娑堟巿鏉冩椂涓嶅垱寤?GUI 鎴栭┍鍔ㄤ細璇濓紝涓嶈嚜鍔ㄩ噸璇曘€備富绋嬪簭缁ф壙鍚姩鍣ㄦ潈闄愶紝鐩存帴杩愯涓荤▼搴忕殑璇婃柇涓?CLI 鍏ュ彛涓嶄富鍔ㄦ彁鏉冦€傚惎鍔ㄥ姞閫熸椂鍦ㄧ敵璇疯妭鐐圭エ鎹墠锛屾鏌ユ湰鏈烘湇鍔＄鐞嗗櫒鐨勫垱寤烘湇鍔℃潈闄愶紝闅忓嵆鍏抽棴妫€鏌ュ彞鏌勩€傛嫆缁濊闂垨妫€鏌ュけ璐ュ垯鍋滄鍚姩锛屼笉娉ㄥ唽椹卞姩锛屼笉鍥為€€鐩磋繛銆傜獥鍙ｅ拰鏃ュ織鏄剧ず鑴辨晱鍘熷洜锛屼繚鐣欓涓敊璇€傞獙鏀惰鐩栨竻鍗曡寖鍥淬€佹潈闄愭嫆缁濄€佽祫婧愭竻鐞嗗拰绐楀彛鎻愮ず銆傚洖閫€浣跨敤鍘熼厤濂楃▼搴忓拰蹇嵎鏂瑰紡锛屼笉鍙樻洿绯荤粺 UAC 绛栫暐銆?
1. **鏋勫缓涓庡弻鍑汇€?* Cargo 鐢熸垚鍚姩鍣ㄥ拰 SDK 楠岃瘉绋嬪簭涓や釜 EXE銆傜紪璇戝櫒浠庝粨搴撶殑 `vpn-config/ca/ca.pem` 鍜?`vpn-config/sdk/sdk-identity.pem` 宓屽叆鎺у埗闈?CA 涓庡鎴风韬唤銆備换涓€鏂囦欢缂哄け鏃舵瀯寤哄け璐ャ€傚弻鍑?`sdk-client.exe` 鍚庯紝瀹冨惎鍔ㄥ悓鐩綍鐨?`simple-vpn-client.exe --status-pipe --gui` 骞剁瓑寰呭瓙杩涚▼缁撴潫銆備富绋嬪簭鍏堣褰曞惎鍔ㄦ椂鍒伙紝鍐嶆寜鍙傛暟鍒嗘淳銆?[Cargo 浜岃繘鍒跺畾涔塢(../crates/app/client/Cargo.toml) 路 [UDP 瀵嗛挜宓屽叆](../crates/app/client/src/native_udp.rs#L300) 路 [鍚姩鍣?main 路 gui_launcher.rs:6](../crates/app/client/src/gui_launcher.rs#L6) 路 [SDK main 路 main.rs:65](../crates/app/client/src/main.rs#L65)
2. **鍒涘缓绐楀彛銆?* 浠?EXE 鍚岀洰褰曡鍙栨渶澶?16 KiB 鐨?`sdk-client.json`锛岃В鏋愭帶鍒堕潰鍦板潃銆侀┍鍔ㄨ矾寰勫拰璇婃柇閰嶇疆銆傛樉寮忚姹傜姸鎬佺閬撴椂锛屽垱寤哄け璐ヤ細缁撴潫鍚姩銆備粎鐢?trace 鍚敤鏃跺厑璁哥户缁苟璁板綍璇婃柇閿欒銆傞殢鍚庢敞鍐岀獥鍙ｇ被銆佸垱寤烘帶浠躲€佽鍙栭粯璁ゆ父鎴忔暟鎹苟鎺㈡祴 Steam 瀹夎淇℃伅锛岃缃?100 ms 瀹氭椂鍣ㄣ€俉indows 娑堟伅寰幆鎶婃寜閽€佸畾鏃跺櫒銆佸叧闂垎鍒氦缁?`action`銆乣update` 鍜屽仠姝㈤€昏緫銆?[run 路 gui.rs:604](../crates/app/client/src/gui.rs#L604) 路 [initialize_controls 路 gui.rs:715](../crates/app/client/src/gui.rs#L715) 路 [window_proc 路 gui.rs:530](../crates/app/client/src/gui.rs#L530)
3. **鐧诲綍涓庡尯鏈嶇洰褰曘€?* ID 101 娓呮帀鍏堝墠鍖烘湇鐩綍鍜屼护鐗岋紝璇诲彇璐﹀彿瀵嗙爜銆佹竻绌哄瘑鐮佹锛屽啀鍚姩 `sdk-login` 绾跨▼銆傛帶鍒堕潰浣跨敤閰嶇粰鐨?TLS 瀹㈡埛绔紝浠呭厑璁?HTTPS锛屾渶浣?TLS 1.3锛孒TTP/1锛岀姝㈤噸瀹氬悜銆佷唬鐞嗗拰鑷姩閲嶈瘯锛岃姹傝秴鏃?10 绉掋€傚厛鍚?`/v1/login` 鎻愪氦鐧诲綍锛岃姹?HTTP 200銆佷护鐗岄暱搴?1鈥?096銆丄SCII 鍙墦鍗颁笖鏈繃鏈熴€傚啀甯?Bearer 璇锋眰 `/v1/areas?game=<鎵€閫夋父鎴?`锛屾牎楠屾渶澶?128 鏉″尯鏈嶇殑 ID 涓庢樉绀哄悕銆傜姸鎬佺閬撶户缁敤 `gui.lines` 璁板綍鐩綍鏌ヨ闃舵銆?[submit_login 路 gui.rs:259](../crates/app/client/src/gui.rs#L259) 路 [gui_login 路 control_plane.rs:181](../crates/app/client/src/control_plane.rs#L181) 路 [login_with 路 control_plane.rs:131](../crates/app/client/src/control_plane.rs#L131) 路 [fetch_areas 路 control_plane.rs:236](../crates/app/client/src/control_plane.rs#L242) 路 [tls_builder 路 control_plane.rs:373](../crates/app/client/src/control_plane.rs#L373)
4. **缁撴灉鍥炲埌 UI銆?* 宸ヤ綔绾跨▼閫氳繃瀹归噺 1 鐨勯€氶亾杩斿洖銆傜獥鍙ｅ畾鏃惰鍙栵紝闈炵┖鍒楄〃榛樿閫夌涓€鏉★紝鏈夋晥绌哄垪琛ㄦ樉绀衡€滄殏鏃犲彲鐢ㄥ尯鏈嶁€濄€傚け璐ヤ細鏄剧ず鏈閿欒锛岀嚎绋嬫柇寮€鍗曠嫭鎶ュ憡銆侷D 105 鍏佽鍦ㄦ棤浼氳瘽鏃堕€夋嫨骞朵繚瀛樻父鎴忔枃浠躲€?[update 路 gui.rs:435](../crates/app/client/src/gui.rs#L435) 路 [pick 路 gui.rs:404](../crates/app/client/src/gui.rs#L404) 路 [steam_installation 路 gui.rs:147](../crates/app/client/src/gui.rs#L147)

## 璐﹀彿鍦ㄧ嚎蹇冭烦

### SDK 绠€鍖栫獥鍙?
#### 淇濇寔鐧诲綍锛圵indows 鏈湴鎭㈠宸叉帴鍏ワ紝缁湡寰呭绔悎鍚岋級

- 当前 Windows 用户通过 DPAPI 保护登录令牌，缓存按控制面地址校验，记录上限 16 KiB，原子替换，不保存密码。关闭保留缓存，切换账号清除缓存。验证成功后恢复账号和目录，加速仍需手动启动。会员授权由控制面判定。详见[控制面判定登录有效性](#控制面判定登录有效性)。参考 xacc-route-sdk2 提交 `c5562bbfd47124e5e48e84eba6795d2338b19fd8` 的 `docs/linux-steamos-decky-acceleration-design.md:189`，Windows 使用 DPAPI。
鐧诲綍椤靛彧鏄剧ず鐢ㄦ埛鍚嶃€佸瘑鐮佸強鐧诲綍缁撴灉銆傜櫥褰曟垚鍔熷悗杩涘叆娓告垙鍜屽尯鏈嶉€夋嫨椤碉紝榛樿璇诲彇棰勭疆娓告垙鐨勫尯鏈嶃€傛父鎴忓彉鏇磋嚜鍔ㄥ埛鏂板尯鏈嶏紝娓呴櫎鏃ч€夋嫨骞堕殧绂昏繜鍒扮粨鏋溿€傚悓涓€璐﹀彿鐨勫績璺崇户缁繍琛屻€傜洰褰曡幏鍙栧け璐ヤ繚鐣欑櫥褰曠姸鎬侊紝鍙噸鏂伴€夋嫨娓告垙鎴栧埛鏂般€?
鍔犻€熷拰鍋滄鍏辩敤涓€涓寜閽€傚尯鏈嶅姞杞藉強浼氳瘽鍚仠鏈熼棿绂佹閲嶅鎻愪氦锛屽仠姝㈠畬鎴愬悗鎭㈠閫夋嫨銆傝妭鐐硅璇佸畬鎴愬悗鏄剧ず姝ｅ湪鍚敤鍔犻€燂紝鎹曡幏瑙勫垯銆佷笅琛岀嚎绋嬪拰椹卞姩灏辩华鍚庢樉绀哄姞閫熸垚鍔熴€傚け璐ユ樉绀洪樁娈靛拰鍘熷洜锛屼繚鐣欑幇鏈夐€€鍑烘竻鐞嗛『搴忋€傝瘖鏂懡浠ゅ拰娓告垙璺緞鎿嶄綔鏀惧湪鍙睍寮€鐨勫伐鍏峰尯鍩熴€?
楠屾敹瑕嗙洊鏈湴鍚堟垚 TLS 鐧诲綍銆佹父鎴忓垏鎹€佺洰褰曞け璐ュ悗鐨勫埛鏂般€佸仠姝㈠拰閫€鍑恒€佹崟鑾峰氨缁墠鍚庣殑鏄剧ず鍙婂け璐ユ彁绀恒€傜湡瀹為┍鍔ㄥ拰鍏綉楠屾敹鎸夋棦鏈夋巿鏉冩墽琛屻€?
GUI 持有账号心跳，停止加速后继续上报在线状态。退出或切换账号时停止并等待心跳线程退出。详见 [GUI](../crates/app/client/src/gui.rs) 和[心跳实现](../crates/app/client/src/control_plane/heartbeat.rs)。

`POST /v1/sdk/heartbeat` 使用登录返回的 Bearer access_token，发送 application/json，role 为 sdk。HTTP 204 为空响应。首次 expires_at 仅作兼容记录。

蹇冭烦榛樿浣跨敤閰嶇疆鐨?`control_plane`銆傚悓涓€鎺у埗闈㈢殑鍐呭缃戝叆鍙ｄ笉鍚屾椂锛孏UI 鍜屽緟鏈洪厤缃彲浠ュ彟濉?`heartbeat_control_plane`銆傚績璺冲鐢ㄥ浐瀹?CA 涓庡鎴风璇佷功鐨?TLS 1.3 閰嶇疆锛岄獙璇佹湇鍔＄璇佷功閾惧拰涓绘満韬唤銆俒鍥哄畾 TLS](../crates/app/client/src/control_plane.rs#L392)

鐜版湁璁惧韬唤淇濈暀鍦ㄦ湰鏈猴紝鐢卞畨瑁呯▼搴忕鐞嗐€俒瀹夎鍏ュ彛](../scripts/initialize-device-id.ps1) 路 [Windows 鏈満闆嗘垚娴嬭瘯](../crates/app/client/tests/heartbeat.rs)

## 鍔犻€熴€佺绁ㄤ笌鑺傜偣璁よ瘉

鍛戒护琛屼娇鐢?`--connect <sdk-client.json> <game> <area> <game.exe>`锛屼粠缁ф壙鐨勬爣鍑嗚緭鍏ョ閬撹鍙栫櫥褰曞嚟鎹紝鎸夋帶鍒堕潰鐩綍鏍稿鎵€閫夊尯鏈嶏紝鍐嶅鐢?GUI 鐨勮鍒欍€佺绁ㄣ€乁DP 璁よ瘉涓庨┍鍔ㄦ祦绋嬨€傞€氳繃 Ctrl+C 鍋滄浼氳瘽銆?
1. **鍚姩浼氳瘽绾跨▼銆?* ID 102 妫€鏌ヤ笂娆￠┍鍔ㄦ竻鐞嗘槸鍚﹀畬鏁淬€佸尯鏈嶇洰褰曞拰浠ょ墝鏄惁瀛樺湪锛屽苟鏍稿鐩綍涓庡綋鍓嶆父鎴忎竴鑷淬€傛父鎴?EXE 璺緞鍙湪鍚姩娓告垙鏃朵娇鐢ㄣ€傛竻闄ゅ仠姝㈡爣蹇椾笌绐楀彛闃舵锛屽啀鍚姩 `sdk-session`銆傜獥鍙ｆ樉绀衡€滄鍦ㄥ噯鍏ュ拰鍑嗗椹卞姩鈥濄€傜嚎绋嬪彇寰楄法杩涚▼椹卞姩浜掓枼閿侊紝閲嶇疆琛ヨ璇佽娴嬶紝鎸夌獥鍙ｅ凡鏍稿鐨勬父鎴忓拰鍖烘湇缁勮璇锋眰銆?[action 路 gui.rs:306](../crates/app/client/src/gui.rs#L306) 路 [selected_path 路 gui.rs:412](../crates/app/client/src/gui.rs#L412) 路 [start_session 路 gui.rs:198](../crates/app/client/src/gui.rs#L198) 路 [acquire_mutex 路 main.rs:467](../crates/app/client/src/main.rs#L467)
2. **鏈満鍓嶇疆妫€鏌ャ€?* 瀵?DLL 涓?SYS 璁＄畻 SHA-256 骞朵笌鍥哄畾璧勪骇鏍稿銆傚鎴风浣跨敤缂栬瘧鏃朵粠 `vpn-config/vpn-keys/udp32.bin` 宓屽叆鐨?32 瀛楄妭瀵嗛挜銆備换涓€姝ュけ璐ュ潎鍦ㄦ湰杞绁ㄥ墠杩斿洖銆?[鍘熺敓 prepare_v02_gui 路 native_udp.rs:286](../crates/app/client/src/native_udp.rs#L286) 路 [validate_assets 路 native_udp.rs:241](../crates/app/client/src/native_udp.rs#L241)
3. **先取策略，再签票。** GET /v1/game-rules?game=<游戏> 只传游戏，响应上限 16 KiB、64 条规则。校验、编译成功并检查取消后才向 /v1/sessions 提交 game 和 area，携带 Bearer 和 VPN-Wire-Version 0.3。签票要求 HTTP 201，401、403、503 分别提示登录、权限或节点不可用。
4. **鏍￠獙鍦板潃骞舵嫧鍙枫€?* 妫€鏌?`node_endpoint` 鐨勫湴鍧€涓庣鍙ｃ€乣peer_ip` 鐨勫湴鍧€绫诲埆銆傚垱寤?IPv4 UDP socket锛岃皟鐢?`connect(peer)`锛岃缃敹鍙戣秴鏃跺悇 50 ms锛屽皢绛剧エ寰楀埌鐨?SID銆佺エ鎹拰鏁版嵁鎶ュ瘑閽ヤ紶鍏?`ClientControl`銆?[绛剧エ鍦板潃鏍￠獙 路 control_plane.rs:448](../crates/app/client/src/control_plane.rs#L448) 路 [涓婅溅鐐逛笌鎹曡幏鑼冨洿 路 native_udp.rs:306](../crates/app/client/src/native_udp.rs#L306) 路 [dial_v02 路 native_udp.rs:317](../crates/app/client/src/native_udp.rs#L317) 路 [ClientControl::new 路 vpn_v02.rs:181](../crates/foundation/core/src/vpn_v02.rs#L181)
5. **绛夊緟鑺傜偣纭銆?* 棣栨 `tick` 鐢熸垚闅忔満 8 瀛楄妭璇锋眰 ID銆侫UTH 姝ｆ枃鐢辫姹?ID 涓庣エ鎹粍鎴愶紝鍒濆闂撮殧 500 ms锛屾€绘湡闄?5 绉掋€傚惊鐜鏌ュ仠姝㈡爣蹇楋紝鍙妸瑙ｇ爜鎴愬姛鐨?AUTH_OK 浜ょ粰鐘舵€佹満銆傜煭鏃舵棤鏁版嵁銆佹寚瀹氱殑 Windows UDP 閿欒缁х画绛夊緟銆傜姸鎬佹満鏍稿搴旂瓟 ID 鍜屾湡闄愬悗缁撴潫灏濊瘯銆傚叾浣欐帴鏀堕敊璇€佸彇娑堟垨瓒呮椂灏嗙粨鏉熷惎鍔ㄣ€?[鍙戦€佸拰鎺ユ敹寰幆 路 native_udp.rs:341](../crates/app/client/src/native_udp.rs#L341) 路 [tick 路 vpn_v02.rs:218](../crates/foundation/core/src/vpn_v02.rs#L218) 路 [on_control 路 vpn_v02.rs:282](../crates/foundation/core/src/vpn_v02.rs#L282) 路 [begin 路 vpn_v02.rs:317](../crates/foundation/core/src/vpn_v02.rs#L317)
6. **浜ゆ帴缁欒浆鍙戝涓汇€?* 浣跨敤 `peer_ip` 浣滀负铏氭嫙 IP锛屼繚瀛樻帶鍒剁姸鎬佸拰鍘?UDP socket锛屾挙閿€鎻℃墜闃舵鐨勮鍙栬秴鏃讹紝鏋勫缓 `Startup`锛屾惡甯﹀凡缂栬瘧绛栫暐銆侀槦鍒楀叆鍙ｅ拰妗岄潰鎹曡幏妯″紡銆傛甯?GUI 浠ュ姩鎬佹父鎴忚韩浠藉惎鍔紝鍏佽姝ゆ椂娓告垙灏氭湭杩愯銆傝璇佸悗銆佸紑濮嬭浆鍙戝墠鐨勪腑姝㈣矾寰勬湁涓撻棬鐨勫師 socket 涓嬬嚎澶勭悊銆?[from_vpn_v02 路 lib.rs:53](../crates/foundation/core/src/lib.rs#L53) 路 [prepare_socket 路 native_udp.rs:260](../crates/app/client/src/native_udp.rs#L260) 路 [udp_policy_host 路 udp_host.rs:66](../crates/foundation/core/src/udp_host.rs#L66) 路 [瀹夸富鏋愭瀯 路 udp_host.rs:180](../crates/foundation/core/src/udp_host.rs#L180) 路 [椹卞姩澶辫触鍚庝笅绾挎祴璇?路 native_udp.rs:1744](../crates/app/client/src/native_udp.rs#L1744)

## 椹卞姩鎵€鏈夋潈涓庡仠姝?
**鍚姩銆?* 鍦ㄤ細璇濅簰鏂ラ攣鍐咃紝`run_driver` 妫€鏌ュ彇娑堜笌 SYS 鏂囦欢锛岀簿纭姞杞?DLL锛岃В鏋愮敓鍛藉懆鏈熷拰鏁版嵁闈㈢鍙凤紝妫€鏌ョ郴缁熼┍鍔ㄧ洰鐨勮矾寰勫強棰勫瓨鍐茬獊銆傚鍒舵椂淇濈暀鏈鏂板缓鏂囦欢鐨勫彞鏌勩€傛敞鍐?`netfilter2` 鍚庣粰鏈嶅姟 10 绉掕繘鍏?RUNNING銆傛敞鍐屽け璐ュ皾璇曞垹闄ゆ柊寤烘枃浠讹紝绛夊緟澶辫触璧板仠姝€佹敞閿€鍜屾竻鐞嗐€傛湇鍔¤繍琛屾椂鎵嶆爣璁?`driver=ready` 骞惰緭鍑哄惎鍔ㄦ竻鍗曘€?[run_driver 路 main.rs:514](../crates/app/client/src/main.rs#L514) 路 [load_exact 路 lib.rs:28](../crates/platform/windows/native-library/src/lib.rs#L28) 路 [Api::load 路 native_udp.rs:450](../crates/app/client/src/native_udp.rs#L450) 路 [copy_driver 路 main.rs:972](../crates/app/client/src/main.rs#L972) 路 [wait_until_running 路 main.rs:1203](../crates/app/client/src/main.rs#L1203) 路 [startup_checklist 路 main.rs:1472](../crates/app/client/src/main.rs#L1472)

**鎺ュ叆鎹曡幏銆?* 鍒涘缓闃熷垪涓?socket 鐨?Windows 浜嬩欢锛岄噸缃鏁帮紝鍑嗗 UDP銆佸彈绠?TCP 鍜?IP 鍥炶皟琛紝璁剧疆 NFAPI 閫夐」骞惰皟鐢?`nf_init`銆傚惎鍔ㄨ韩浠借В鏋愬伐浣滅嚎绋嬶紝鏋勯€犲熀纭€瑙勫垯锛孏UI 鎶?SDK 鑷韩 PID 鏀捐瑙勫垯缃簬琛ㄩ锛屽啀瑁呭叏杩涚▼ IPv4 UDP 鎹曡幏鍜?TCP 杩炴帴鎸囩ず瑙勫垯銆傚畨瑁呮垚鍔熷悗鍒锋柊 Windows DNS 缂撳瓨骞跺紑鏀惧惎鍔ㄦ父鎴忥紝闅忓悗缃細璇濆拰 worker 灏辩华锛岃繘鍏ュ涓诲惊鐜€侷D 104 鍙悜 Steam 璇锋眰鍚姩 App 730锛屾垨鐩存帴鎵ц鎵€閫夋父鎴忋€?[run 路 native_udp.rs:1466](../crates/app/client/src/native_udp.rs#L1466) 路 [capture_rules 路 native_udp.rs:1622](../crates/app/client/src/native_udp.rs#L1622) 路 [ManagedTcp::start 路 tcp.rs:311](../crates/app/client/src/native_udp/tcp.rs#L311) 路 [run_initialized 路 native_udp.rs:1655](../crates/app/client/src/native_udp.rs#L1655) 路 [prepare_gui_capture 路 native_udp.rs:1643](../crates/app/client/src/native_udp.rs#L1643) 路 [鍚姩娓告垙 路 gui.rs:359](../crates/app/client/src/gui.rs#L359)

**鍋滄璇锋眰銆?* 鐐瑰嚮 ID 103 鎴栧叧闂獥鍙ｄ細璁剧疆鍋滄鏍囧織銆佸敜閱掓帶鍒跺惊鐜€傜獥鍙ｅ叧闂繕绛夊緟鐧诲綍涓庝細璇濈粨鏋滈€氶亾缁撴潫锛屽啀閿€姣佺獥鍙ｃ€俆CP 鍋滄鏃舵挙涓嬫柊浜嬩欢鍙戦€佺锛屽鐞嗗凡鎸傝捣鐨勮姹傦紝鏃犲叧杩炴帴鏀捐锛屽叾浣欐嫆缁濓紝绛夊緟韬唤绾跨▼骞舵竻鎺夋湰浼氳瘽娴佹槧灏勩€傚涓绘挙閿€瑙勫垯銆佺瓑寰?UDP 韬唤绾跨▼銆佸皾璇曞崗璁笅绾匡紝鍐嶈皟鐢?NFAPI 閲婃斁鍑芥暟銆?[鎸夐挳鍒嗘淳 路 gui.rs:306](../crates/app/client/src/gui.rs#L306) 路 [WM_CLOSE 路 gui.rs:530](../crates/app/client/src/gui.rs#L530) 路 [绐楀彛绛夊緟 路 gui.rs:435](../crates/app/client/src/gui.rs#L435) 路 [ManagedTcp::stop 路 tcp.rs:620](../crates/app/client/src/native_udp/tcp.rs#L620) 路 [鎾ら攢瑙勫垯 路 native_udp.rs:1655](../crates/app/client/src/native_udp.rs#L1655) 路 [join_identity 路 native_udp.rs:1412](../crates/app/client/src/native_udp.rs#L1412) 路 [close_udp_control 路 native_udp.rs:1456](../crates/app/client/src/native_udp.rs#L1456)

**褰掕繕璧勬簮銆?* NFAPI 閲婃斁鍚庢鏌ュ洖璋?worker 璁℃暟銆傜‘璁ら潤姝㈡墠娓呯┖鍏ㄥ眬鍥炶皟鍜?IP 琛ㄦ寚閽堛€傛棤娉曠‘璁ゆ椂淇濈暀鐩稿叧瀵硅薄鍜?DLL锛屾姤鍛?`native_udp_callbacks_not_quiescent`銆傚灞傚仠姝㈡湇鍔°€佹敞閿€銆佸垹闄ゆ湰杞垱寤虹殑鏂囦欢锛屽苟缁撳悎杩愯涓庢竻鐞嗙粨鏋滄姤鍛婇€€鍑虹爜銆傚洖璋冩湭闈欐銆佽鍒欐竻鐞嗗け璐ユ垨妯″潡浠嶅姞杞界瓑璺緞浼氭爣璁?`cleanup_requires_restart`锛屽悓涓€杩涚▼鍐嶆鐐瑰嚮鍔犻€熸椂妫€鏌ユ鏍囪銆傛渶鍚庨噴鏀句細璇濅簰鏂ラ攣銆?[鍥炶皟闈欐妫€鏌?路 native_udp.rs:1546](../crates/app/client/src/native_udp.rs#L1546) 路 [鍘熺敓鍒嗘敮娓呯悊 路 main.rs:609](../crates/app/client/src/main.rs#L609) 路 [cleanup_driver_with 路 main.rs:1248](../crates/app/client/src/main.rs#L1248) 路 [report_driver_result 路 main.rs:667](../crates/app/client/src/main.rs#L667) 路 [閿佺殑閲婃斁 路 gui.rs:198](../crates/app/client/src/gui.rs#L198)

## 鎹曡幏涓庤浆鍙?
| 璺緞 | 瀹為檯鎵ц鍜屽け璐ヨ竟鐣?| 婧愮爜 |
| --- | --- | --- |
| UDP 绔偣涓庤韩浠?| 鍒涘缓鍥炶皟淇濆瓨绔偣 ID銆佽繘绋嬪拰瀹炰緥浠ｆ暟銆傚叧闂洖璋冮€€褰硅瀹炰緥銆傛敹鍙戝洖璋冩牎楠岄暱搴︺€佸湴鍧€銆侀€夐」鍙婃崟鑾疯寖鍥淬€傞娆￠亣鍒拌韩浠芥椂澶嶅埗鍥炶皟鏁版嵁鍚庡叆鏈夌晫闃熷垪锛岀嚎绋嬫寜 PID 鏌ヨ瀹為檯 EXE 鍚嶏紝棣栧寘鍜屽悗缁寘鍧囦娇鐢ㄨ韬唤杩涘叆鎺у埗闈㈣鍒欍€傝韩浠芥煡璇㈠け璐ヨ鎷掔粷銆傚凡鐭ヨ韩浠芥湁蹇€熷叆鍙ｏ紝淇濈暀鏃у寘鍏堜氦浠樼殑椤哄簭銆?| [created 路 native_udp.rs:689](../crates/app/client/src/native_udp.rs#L689) 路 [closed 路 native_udp.rs:748](../crates/app/client/src/native_udp.rs#L748) 路 [鏀跺彂鍏辩敤鐨?ABI 鏍￠獙](../crates/app/client/src/native_udp.rs#L888) 路 [queue_unresolved 路 native_udp.rs:938](../crates/app/client/src/native_udp.rs#L938) 路 [open_binding 路 native_udp.rs:396](../crates/app/client/src/native_udp.rs#L396) 路 [handle_identity_packet 路 native_udp.rs:1102](../crates/app/client/src/native_udp.rs#L1102) |
| UDP 绛栫暐 | 鏅€氶鍖呫€佸凡瑁佸喅娴侀噺鍙?DNS 鍒嗛槦鍒椼€傚涓绘寜搴忔秷璐癸紝娴佽〃涓婇檺 4096銆傛櫘閫氭祦淇濈暀棣栨鍔ㄤ綔銆傜洰鐨勭鍙?53 鎸夋瘡娆℃煡璇㈠彇闂鍚嶃€傜洰鏍囪鍒欐寜鏈嶅姟绔『搴忓彇棣栦釜瀹屾暣鍖归厤锛岄殢鍚庣敤鍚岃繘绋嬪悓鍗忚鍏滃簳锛屾渶鍚庨粯璁?Direct銆侭lock 娑堣垂璇ヨ緭鍏ワ紝Direct 鐢ㄥ師鍦板潃鍜岄€夐」 post锛孭roxy/Redirect 鍦ㄥ綋鍓嶅涓昏蛋闅ч亾銆?| [submit_datagram 路 udp_host.rs:125](../crates/foundation/core/src/udp_host.rs#L125) 路 [poll_ordinary 路 udp_host.rs:291](../crates/foundation/core/src/udp_host.rs#L291) 路 [route_remote 路 udp_policy.rs:277](../crates/foundation/core/src/udp_policy.rs#L277) 路 [娴佸姩浣滈攣瀹?路 udp_policy.rs:519](../crates/foundation/core/src/udp_policy.rs#L519) 路 [dispatch 路 udp_host.rs:404](../crates/foundation/core/src/udp_host.rs#L404) |
| UDP 涓婁笅琛?| 浠ｇ悊 DNS 鍙妸绾夸笂鐩殑绔偣鎹㈡垚閰嶇疆 resolver锛屽涓讳繚瀛樺師 NFAPI 鍥炵亴鍏冩暟鎹€備笂琛屾鏌?MTU 涓庢槧灏勫啿绐侊紝鐢熸垚鍐呭眰 IPv4/UDP 鎶ユ枃锛岀粡宸茶繛鎺?socket 鍙戦€併€備笅琛岃В鐮併€佹牳瀵逛細璇濅笌鍙嶅悜鏄犲皠锛岀‘璁ょ鐐瑰疄渚嬩粛瀛樻椿锛屽啀鎸変繚瀛樼殑鍘熷湴鍧€鍜岄€夐」鍥炴姇銆?| [dispatch 路 udp_host.rs:404](../crates/foundation/core/src/udp_host.rs#L404) 路 [send_request 路 udp_host.rs:809](../crates/foundation/core/src/udp_host.rs#L809) 路 [build_udp_packet 路 lib.rs:517](../crates/foundation/core/src/lib.rs#L517) 路 [receive_next_checked 路 udp_host.rs:895](../crates/foundation/core/src/udp_host.rs#L895) 路 [receive_udp_packet 路 lib.rs:476](../crates/foundation/core/src/lib.rs#L476) 路 [post 路 native_udp.rs:1167](../crates/app/client/src/native_udp.rs#L1167) |
| DNS 涓庨殢鍚庢柊娴?| 椹卞姩浜や粯鐨?DNS 鍥炲寘杩涘叆鐙珛鐨?128 鎶ユ枃闃熷垪锛屾弧鏃舵嫆缁濆苟璁℃暟銆備笂琛?DNS 闃熷垪涓?64銆傛闈㈢鎸夊湪閫旀煡璇㈠叧鑱斿簲绛旓紝鍥炴姇鍓嶆洿鏂板悓鍩熷悓鍦板潃鏃忕殑鏄犲皠銆傛柊娴佸尮閰嶄娇鐢ㄤ細璇濈紦瀛橈紝鎺ュ彈闆?TTL銆傛渶澶氫繚瀛?256 涓煙鍚嶏紝婊℃椂鎸夋渶杩戞垚鍔熷簲绛斿搴旂殑鏌ヨ椤哄簭娣樻卑鏈€鏃у煙鍚嶃€傚悓涓€ IP 瀵瑰簲澶氬煙鍚嶆椂浠嶆寜瑙勫垯椤哄簭姹傚€笺€?| [瀛︿範鏃舵満 路 udp_host.rs:66](../crates/foundation/core/src/udp_host.rs#L66) 路 [observe_dns_query 路 udp_host.rs:1051](../crates/foundation/core/src/udp_host.rs#L1051) 路 [observe_dns_reply 路 udp_host.rs:1086](../crates/foundation/core/src/udp_host.rs#L1086) 路 [expire_dns 路 udp_host.rs:1035](../crates/foundation/core/src/udp_host.rs#L1035) 路 [鍏变韩 IP 涓庨浂 TTL 鐢ㄤ緥 路 udp_host.rs:2026](../crates/foundation/core/src/udp_host.rs#L2026) |
| TCP 棣栬繛鎺?| NFAPI 瀵圭鍚堟潯浠剁殑杩炴帴鎸傝捣骞跺叆闃燂紝闃熷垪婊℃椂鍐欏叆闃绘柇銆傝韩浠界嚎绋嬪彇寰楀疄闄呰繘绋嬪悕涓庢湰鍦拌矾鐢憋紝鎺у埗闈㈣鍒欏喅瀹氬姩浣滐紝韬唤閿欒闃绘柇銆侱irect/Block 绔嬪嵆瀹屾垚璇锋眰銆備唬鐞嗗姩浣滃厛鏍稿绔彛銆佹帴鍙ｅ拰娴佸閲忋€佷繚瀛樻祦銆佸畨瑁呮崟鑾疯鍒欙紝鍐嶅彂甯冪储寮曞苟瀹屾垚杩炴帴銆傝鍒欏畨瑁呭け璐ユ椂鎾ら攢娴佸苟鎷掔粷璇锋眰銆?| [connect 路 tcp.rs:151](../crates/app/client/src/native_udp/tcp.rs#L151) 路 [韬唤绾跨▼涓庨€氶亾 路 tcp.rs:311](../crates/app/client/src/native_udp/tcp.rs#L311) 路 [tcp_action 路 udp_host.rs:383](../crates/foundation/core/src/udp_host.rs#L383) 路 [decide 路 tcp.rs:417](../crates/app/client/src/native_udp/tcp.rs#L417) 路 [install_except 路 tcp.rs:393](../crates/app/client/src/native_udp/tcp.rs#L393) |
| TCP 鏁版嵁涓庡叧闂?| IP 鍥炶皟鎺ユ敹瀹屾暣鎶ユ枃锛屽涓诲尮閰嶆椿鍔ㄦ祦鍚庡鐞?SYN MSS銆佸湴鍧€绔彛鍙婃牎楠屽拰锛屽鐢ㄥ綋鍓?UDP 闅ч亾銆備笅琛屾仮澶嶅師绔偣鍜屾帴鍙ｅ啀鎵ц IP post銆傝褰曞弻鍚戞椿鍔ㄣ€佸叧闂強绌洪棽鐘舵€併€傚洖鏀舵祦闇€澶勭悊绔偣缁堟涓庤鍒欐洿鏂板け璐ワ紝鏈€鍚庨噴鏀炬槧灏勩€?| [capture 路 tcp.rs:215](../crates/app/client/src/native_udp/tcp.rs#L215) 路 [tick 路 tcp.rs:493](../crates/app/client/src/native_udp/tcp.rs#L493) 路 [send_selected_tcp 路 tcp_packet.rs:97](../crates/foundation/core/src/tcp_packet.rs#L97) 路 [receive_tcp_packet 路 tcp_packet.rs:127](../crates/foundation/core/src/tcp_packet.rs#L127) 路 [receive 路 tcp.rs:548](../crates/app/client/src/native_udp/tcp.rs#L548) 路 [retire_with 路 tcp.rs:572](../crates/app/client/src/native_udp/tcp.rs#L572) |
| 璋冨害涓庨敊璇?| 涓婅姣忔壒鏈€澶?16 杞紝鎸夎繘绋嬨€侀槦鍒楀強鎺у埗鏈熼檺绛夊緟銆備笅琛屾瘡杞秷璐逛竴娆℃櫘閫氬洖鍖呫€丏NS 鍥炲鍜岄毀閬撴敹鍖咃紝鎸?socket 涓庡洖鍖呴槦鍒椾簨浠剁瓑寰呫€備笅琛屽紓甯搁€€鍑哄敜閱掍笂琛屽苟姹囨€荤粨鏋溿€?| [涓婅寰幆](../crates/app/client/src/native_udp.rs#L1314) 路 [涓嬭寰幆](../crates/app/client/src/native_udp.rs#L1265) |

## TCP 涓?UDP 鐨勫弻鍚戝嚱鏁伴摼

杩欓噷鐨勨€滆浆鍙戝涓烩€濇槸 Windows SDK 杩涚▼鍐呯殑 `UdpPolicyHost`銆傛嫧鍙风嚎绋嬫妸宸茶璇佺殑 socket銆佸崗璁姸鎬佸拰绛栫暐浜ょ粰瀹冿紝鍥炶皟渚ф寔鏈夐槦鍒楀彂閫佺銆傝繙绔笂杞﹁妭鐐逛娇鐢ㄧ绁ㄥ搷搴旂殑 `node_endpoint`銆備互涓嬮摼璺腑鐨勨€滃叆闃?鈫?娑堣垂鈥濊法绾跨▼锛岃妭鐐瑰唴閮ㄧ殑鍑哄彛杞彂灞炰簬鏈嶅姟绔疄鐜般€俒鏈満瀹夸富鏋勯€燷(../crates/app/client/src/native_udp.rs#L260) 路 [绛栫暐闃熷垪涓?socket 鐨勬墍鏈夋潈](../crates/foundation/core/src/udp_host.rs#L66)

### UDP 涓婅涓庝笅琛?
| 椤哄簭 | 璋冪敤涓庝氦浠樺璞?|
| --- | --- |
| 鈶?Windows 鎹曡幏娓告垙鍙戝寘 | [send 鈫?uplink](../crates/app/client/src/native_udp.rs#L817) 璐熻矗涓婅鎻愪氦銆俒receive 鈫?downlink](../crates/app/client/src/native_udp.rs#L851) 璐熻矗椹卞姩涓嬭鍥炴姇鎴栧叆闃熴€備袱鑰呬互鍏变韩璇婚攣璁块棶宸插彂甯冧細璇濆拰绔偣韬唤锛屽垎鍒皟鐢?submit 鍜?submit_receive锛涘垱寤恒€侀€€褰圭鐐瑰強浼氳瘽鎾ら攢闇€瑕佸啓閿併€?|
| 鈶?杩涘叆绛栫暐闃熷垪 | [UdpPolicyAdmission::submit](../crates/foundation/core/src/udp_host.rs#L105) 鈫?[submit_datagram](../crates/foundation/core/src/udp_host.rs#L125) 鈫?鏅€氶鍖咃紡宸叉湁娴侊紡DNS 闃熷垪銆備笂琛岀嚎绋嬪湪 `poll_uplink` 涓秷璐癸紝鏅€氬寘缁?[poll_ordinary](../crates/foundation/core/src/udp_host.rs#L291) 澶嶇敤鎴栧缓绔嬭鍐筹紝DNS 鐩存帴杩涘叆 [dispatch](../crates/foundation/core/src/udp_host.rs#L404) 鎸夋湰娆℃煡璇㈣鍐炽€?|
| 鈶?浠ｇ悊涓婅 | [dispatch](../crates/foundation/core/src/udp_host.rs#L404) 鈫?[send_request](../crates/foundation/core/src/udp_host.rs#L809) 鈫?[send_selected_udp](../crates/foundation/core/src/lib.rs#L379) 鈫?[build_udp_packet](../crates/foundation/core/src/lib.rs#L517) 鈫?[EncryptedUdpSession::seal](../crates/foundation/core/src/lib.rs#L143) 鈫?[encode_data](../crates/foundation/core/src/vpn_v02.rs#L337) 鈫?杩斿洖瀵嗘枃缁?`send_request` 鈫?`UdpSocket::send` 鈫?涓婅溅鐐广€係DK 鐢ㄤ細璇濊櫄鎷?IP 鍜岃櫄鎷熺鍙ｆ瀯閫犲唴灞?UDP 鍖咃紝骞朵繚瀛樺弽鍚戞槧灏勩€侱irect 鍦ㄥ師 endpoint 璋?`nf_udpPostSend`銆侭lock 娑堣垂璇ユ姤鏂囥€?|
| 鈶?鑺傜偣鍥炲寘 | 涓婅溅鐐?鈫?闅ч亾 socket 鈫?`run_downlink` 鈫?`UdpDownlink::tunnel_reply` 鈫?`decode_tunnel_packet`銆傛帶鍒跺抚鎺ㄨ繘浼氳瘽鐘舵€佹満锛孶DP 鏁版嵁鎸夎櫄鎷熺鍙ｅ拰瀵圭杩樺師鍘?flow銆?|
| 鈶?鍥炴姇搴旂敤 | `prepare_udp_reply` 鍙栧師绔偣鍜?NFAPI options锛屾闈?DNS 鍏堟洿鏂扮紦瀛橈紝闅忓悗鐢?`DriverDelivery::receive_udp` 鍥炴姇娓告垙 socket銆?|

### TCP 涓婅涓庝笅琛?
| 椤哄簭 | 璋冪敤涓庝氦浠樺璞?|
| --- | --- |
| 鈶?寤鸿繛鍒よ矾 | [NFAPI connect](../crates/app/client/src/native_udp/tcp.rs#L151) 鈫?[enqueue_connect](../crates/app/client/src/native_udp/tcp.rs#L182) 鈫?[韬唤绾跨▼](../crates/app/client/src/native_udp/tcp.rs#L311) 鈫?[ManagedTcp::tick](../crates/app/client/src/native_udp/tcp.rs#L493) 鈫?[decide](../crates/app/client/src/native_udp/tcp.rs#L417) 鈫?[tcp_action](../crates/foundation/core/src/udp_host.rs#L383)銆侱irect 鎴?Block 鐩存帴瀹屾垚杩炴帴璇锋眰銆備唬鐞嗗厛瀹夎浜斿厓缁勬崟鑾疯鍒欏苟璁板綍鍘熸帴鍙ｏ紝鍐嶈皟鐢?`nf_completeTCPConnectRequest` 鏀捐寤鸿繛銆?|
| 鈶?鎹曡幏棣栦釜 SYN 鍜屽悗缁姤鏂?| [ip_send](../crates/app/client/src/native_udp/tcp.rs#L199) 鈫?[capture](../crates/app/client/src/native_udp/tcp.rs#L215) 鈫?IP 鎶ユ枃闃熷垪 鈫?[ManagedTcp::tick](../crates/app/client/src/native_udp/tcp.rs#L493) 鈫?[UdpPolicyHost::send_tcp](../crates/foundation/core/src/udp_host.rs#L394) 鈫?[send_request](../crates/foundation/core/src/udp_host.rs#L809) 鈫?[send_selected_tcp](../crates/foundation/core/src/tcp_packet.rs#L97)銆傛柊鏄犲皠瑕佹眰鍒濆 SYN銆傛澶勫鐞?MSS銆佹敼鍐欐簮 IP/绔彛骞堕噸绠楁牎楠屽拰銆?|
| 鈶?浠ｇ悊涓婅 | [EncryptedUdpSession::seal](../crates/foundation/core/src/lib.rs#L143) 鈫?[encode_data](../crates/foundation/core/src/vpn_v02.rs#L337) 鈫?瀵嗘枃杩斿洖 [send_request](../crates/foundation/core/src/udp_host.rs#L809) 鈫?`UdpSocket::send` 鈫?涓婅溅鐐广€俆CP 鐨?SYN銆佹暟鎹拰 FIN 閮戒綔涓哄唴灞?IP 鎶ユ枃璧板悓涓€ VPN UDP socket銆?|
| 鈶?杩樺師涓庡洖鐏?| 涓婅溅鐐?鈫?[receive_next_checked / recv](../crates/foundation/core/src/udp_host.rs#L895) 鈫?[authenticate_ipv4](../crates/foundation/core/src/lib.rs#L446) 鈫?[receive_tcp_packet](../crates/foundation/core/src/tcp_packet.rs#L127) 鈫?鎸夎櫄鎷熺鍙ｆ壘鍘?flow锛屾鏌ュ绔拰鏍￠獙鍜岋紝鎭㈠鐩殑鍦板潃涓庣鍙?鈫?[ManagedTcp::receive](../crates/app/client/src/native_udp/tcp.rs#L548) 鈫?`nf_ipPostReceive` 鈫?Windows TCP 鏍?鈫?娓告垙 socket銆?|
| 鈶?鍏抽棴涓庨€€褰?| [tcp::closed](../crates/app/client/src/native_udp/tcp.rs#L186) 鈫?鍏抽棴闃熷垪 鈫?[tick](../crates/app/client/src/native_udp/tcp.rs#L493) 鏇存柊鍏抽棴鐘舵€?鈫?[retire_with](../crates/app/client/src/native_udp/tcp.rs#L572) 澶勭悊绔偣鍜屾崟鑾疯鍒?鈫?閲婃斁 flow 鏄犲皠銆傛暣浼氳瘽鍋滄鍙﹁蛋 [ManagedTcp::stop](../crates/app/client/src/native_udp/tcp.rs#L620)銆?|

### DNS 鏌ヨ鍚嶄笌 resolver

鍋囪搴旂敤閫氳繃鍚屼竴涓?UDP socket 鍏堟煡 `patch.example`锛屽啀鏌?`match.example`銆傜洰鐨勭鍙?53 瑙﹀彂 DNS 鍒嗘敮锛宍dns_question` 灏濊瘯浠?*鏈鎶ユ枃**鐨?Question 瑙ｆ瀽鍚嶇О锛屽啀鎸夎繘绋嬨€佺洰鐨勫湴鍧€銆佸崗璁拰鍩熷悕鏉′欢閫夋嫨鍔ㄤ綔銆傝В鏋愬け璐ユ椂鍩熷悕鏉′欢娌℃湁鍙敤鍚嶇О锛屼粛鎸夊叾浣欐潯浠跺強鍏滃簳瑙勫垯瑁佸喅銆俒瑙ｆ瀽 QNAME](../crates/foundation/core/src/udp_host.rs#L1295) 路 [閫愭瑁佸喅](../crates/foundation/core/src/udp_host.rs#L404)

褰撲笅杞界殑 DNS 瑙勫垯涓?Proxy 涓旀寚瀹?resolver 鏃讹紝搴旂敤鍘熷厛鍙戝線 A:53锛孲DK 鏋勯€犵殑**闅ч亾鍐呭眰 UDP 鍖?*鏀瑰彂缁欒鍒欎腑鐨?B:53銆傚灞?UDP 浠嶅彂寰€涓婅溅鐐广€傚洖鍖呮椂锛孲DK 鐢ㄤ繚瀛樼殑鍘熷湴鍧€鍜?options 鍚戝簲鐢ㄥ洖鐏岋紝搴旂敤缁х画鐪嬪埌 A:53銆侱irect 璧板師 A:53銆侭lock 娑堣垂鏌ヨ銆傝繖閲屽彧娑夊強琚崟鑾风殑 UDP/53銆俒鏀瑰啓涓庡師鍦板潃淇濆瓨](../crates/foundation/core/src/udp_host.rs#L404) 路 [鍥炲寘鎶曢€抅(../crates/foundation/core/src/udp_host.rs#L895)

### 璁よ瘉 ID銆丼ID 鍜?token

绁ㄦ嵁闅?AUTH 鐨勬鏂囧彂閫併€係ID 鏍囪瘑 VPN 浼氳瘽锛? 瀛楄妭璇锋眰 ID 鏍囪瘑姝ゆ鍚姩璁よ瘉鎴栬ˉ璁よ瘉灏濊瘯銆傚悓涓€娆″皾璇曢噸鍙戞椂娌跨敤 ID锛屾柊灏濊瘯鍙栨柊 ID銆備緥瀛愭槸鍚屼竴 SID 鐨勭涓€娆?AUTH_OK 婊炲悗鍒拌揪锛屾伆濂藉鎴风姝ｅ湪琛ヨ璇併€傛牎楠屾湰杞?ID 鍙互鎺掗櫎杩欎唤鏃у簲绛斻€傚綋鍓嶅鎴风鏄庣‘瑕佹眰 AUTH_OK 姝ｆ枃闀?8 瀛楄妭涓斾笌鏈疆鐩哥瓑銆俒鐢熸垚鍜岄噸鍙慮(../crates/foundation/core/src/vpn_v02.rs#L218) 路 [鎶ユ枃濂戠害](../crates/foundation/core/src/vpn_v02.rs#L96) 路 [纭鏉′欢](../crates/foundation/core/src/vpn_v02.rs#L282)

2026-12-25 确认 v0.3 签票契约。登录 access_token 只用于控制面。/v1/sessions 独立返回非零 u64 的规范十进制 SID 和标准 Base64 编码的 token。SDK 校验地址、SID、票据非空、规范编码和 AUTH 容量（16 字节头、8 字节请求 ID、至少 1 字节填充，票据文本上限 65479 字节）。票据格式错误仍返回 vpn-v02-token。编码检查的临时缓冲区用后清零。会话持有原始文本，首次认证、重试和补认证均原样写入 AUTH。SDK 不拆分、不解密、不推断票据内部块长。节点负责解密、解析、验证 SID 绑定与期限。外层数据报格式和填充不变。回环测试以合成 201 核对高位 SID、票据字节和 AUTH_OK。[签票解析](../crates/app/client/src/control_plane.rs#L722)

## 淇濇椿銆佽ˉ璁よ瘉涓庢姤鏂?
- **浼氳瘽淇濇椿銆?* 鑺傜偣鍑嗗叆鍚庢瘡 5 绉掑彂 KEEPALIVE銆傛敹鍒版鏂囦负 1 鐨?KEEPALIVE_ACK 涓斿綋鍓嶆病鏈夎璇佸皾璇曟椂锛岀敓鎴愭柊鐨勮姹?ID 寮€濮嬭ˉ璁よ瘉銆傛部鐢ㄥ師 socket銆丼ID 鍜岀エ鎹紝鍓?5 绉掓瘡 500 ms 閲嶅彂锛屼箣鍚庢瘡绉掗噸鍙戯紝鎬绘湡闄?1 鍒嗛挓銆傚綋鍓嶅疄鐜版病鏈夊崟鐙殑鏅€氫繚娲?ACK 杩炵画缂哄け鍒ょ绾块槇鍊硷紝闈欓粯鏂綉鏃剁獥鍙ｅ彲鑳界户缁樉绀哄凡鍔犻€燂紝鐩磋嚦瑙傚療鍒颁細璇濆け璐ャ€傚尮閰?AUTH_OK 鍚庣粨鏉熷皾璇曘€傝秴鏃惰褰曞師鍥犲苟浠庡涓诲惊鐜繑鍥烇紝瑙﹀彂娓呯悊銆?[tick 路 vpn_v02.rs:218](../crates/foundation/core/src/vpn_v02.rs#L218) 路 [deadline 路 vpn_v02.rs:271](../crates/foundation/core/src/vpn_v02.rs#L271) 路 [on_control 路 vpn_v02.rs:282](../crates/foundation/core/src/vpn_v02.rs#L282) 路 [publish_reauth 路 native_udp.rs:1295](../crates/app/client/src/native_udp.rs#L1295)
- **鏁版嵁鎶ユ牸寮忋€?* 鏅€?GUI 浣跨敤 v0.3 鐨?16 瀛楄妭澶达紝绫诲瀷瑕嗙洊 DATA銆丄UTH銆丄UTH_OK銆並EEPALIVE銆並EEPALIVE_ACK銆丩OGOUT銆係ID 涓哄ぇ绔€傜紪鐮佹寜 16 瀛楄妭濉厖锛岄€愬潡 AES-256 鍔犲瘑銆傝В鐮佹鏌ラ暱搴︺€佸～鍏呫€佺増鏈€丼ID銆佺被鍨嬪拰姝ｆ枃銆備唬鐮佷腑鐨勬棫寮?8 瀛楄妭澶村強鍏朵粬鍔犲瘑妯″紡鍙︽湁鐙珛鍏ュ彛銆?[seal 路 vpn_v02.rs:27](../crates/foundation/core/src/vpn_v02.rs#L27) 路 [open 路 vpn_v02.rs:53](../crates/foundation/core/src/vpn_v02.rs#L53) 路 [validate_body 路 vpn_v02.rs:96](../crates/foundation/core/src/vpn_v02.rs#L96) 路 [legacy_ipv4_header 路 lib.rs:334](../crates/foundation/core/src/lib.rs#L334)
- **涓嬬嚎銆?* 姝ｅ父鍋滄缁忓涓诲彂閫?LOGOUT銆傚惎鍔ㄤ腑姝㈡椂锛屽凡瀹屾垚璁よ瘉鐨勫涓绘湁涓€娆″敖鍔涗笅绾跨殑璺緞銆傚仠姝㈢粨鏋滀粛淇濈暀涓绘祦绋嬪拰娓呯悊澶辫触銆?[abort_startup 路 udp_host.rs:194](../crates/foundation/core/src/udp_host.rs#L194) 路 [logout_control 路 udp_host.rs:232](../crates/foundation/core/src/udp_host.rs#L232) 路 [abort_v02_startup 路 lib.rs:58](../crates/foundation/core/src/lib.rs#L58) 路 [logout_frame 路 vpn_v02.rs:333](../crates/foundation/core/src/vpn_v02.rs#L333)

## 鐘舵€佹煡璇笌楠岃瘉

鐘舵€佺閬撲负 `\\.\pipe\simple-vpn-client-status-<pid>`锛屾寜褰撳墠鐧诲綍浼氳瘽 SID 鎺堜簣璇绘潈闄愶紝鎷掔粷杩滅▼杩炴帴銆傛瘡娆¤繛鎺ヨ鍙栦竴鏉℃渶澶?4096 瀛楄妭鐨?UTF-8 JSON銆傞《灞傚寘鍚?`schema_version`銆乣component`銆乣version`銆乣sampled_at_unix_ms`銆乣uptime_ms`銆乣state`銆乣metrics`銆傝瘖鏂紑鍚椂鏌ヨ杩樹細娑堣垂鏈夌晫 trace 浜嬩欢銆?[绠￠亾鏉冮檺 路 status.rs:290](../crates/app/client/src/status.rs#L290) 路 [Server::start 路 status.rs:377](../crates/app/client/src/status.rs#L377) 路 [snapshot 路 status.rs:249](../crates/app/client/src/status.rs#L249) 路 [trace::snapshot 路 trace.rs:159](../crates/app/client/src/trace.rs#L159) 路 [鏌ヨ宸ュ叿 路 managed-udp-probe.rs:41](../crates/app/client/examples/managed-udp-probe.rs#L41)

瀹￠槄鈥滆繛鎺ユ垚鍔熲€濇椂瑕佺湅鐘舵€佺殑鍐欏叆鐐广€俙admission` 鐨?`stage` 鍙寘浣忔帶鍒堕潰鐨勮鍒欍€佺绁ㄤ笌鍦板潃鏍￠獙锛孶DP 鎷ㄥ彿鍦ㄥ畠杩斿洖鍚庢墽琛屻€傚洜姝?`admission=ready` 鍙互鍏堜簬鑺傜偣璁よ瘉鎴愬姛銆傛湇鍔?RUNNING 鍚庡啓 `driver=ready`锛岃鍒欏畨瑁呭強 GUI DNS 鍒锋柊瀹屾垚鍚庡啓 `session/worker=ready`銆備笟鍔″洖鍖呰繕闇€妫€鏌ユ帴鏀朵笌鎴愬姛鍥炵亴璁℃暟銆?[ADMISSION 鐨勮寖鍥?路 native_udp.rs:303](../crates/app/client/src/native_udp.rs#L303) 路 [stage 路 status.rs:225](../crates/app/client/src/status.rs#L225) 路 [椹卞姩灏辩华 路 main.rs:606](../crates/app/client/src/main.rs#L606) 路 [瀹夸富灏辩华 路 native_udp.rs:1655](../crates/app/client/src/native_udp.rs#L1655) 路 [鍥炵亴璁℃暟 路 native_udp.rs:1349](../crates/app/client/src/native_udp.rs#L1349) 路 [缁堟€?路 status.rs:211](../crates/app/client/src/status.rs#L211)

| 瀵圭収鍦烘櫙 | 鍙洿鎺ュ闃呯殑娴嬭瘯 |
| --- | --- |
| 绐楀彛鐧诲綍銆佹媺绾裤€佸け璐ュ拰鍏抽棴 | [鐪熷疄 GUI 涓庢湰鏈?TLS 鏇胯韩 路 gui_login.rs:292](../crates/app/client/tests/support/gui_login.rs#L292) 路 [trace 涓庣姸鎬佺閬撻€€鍑?路 gui_login.rs:160](../crates/app/client/tests/support/gui_login.rs#L160) |
| 绛剧エ濂戠害銆佸師 socket 璁よ瘉涓庤浆鍙戙€佸惎鍔ㄥけ璐ュ悗涓嬬嚎 | [绛剧エ鍗忚 路 control_plane.rs:543](../crates/app/client/src/control_plane.rs#L543) 路 [涓婅溅鐐瑰洖鐜祴璇?路 native_udp.rs:1843](../crates/app/client/src/native_udp.rs#L1843) 路 [鍚姩澶辫触 路 native_udp.rs:1744](../crates/app/client/src/native_udp.rs#L1744) |
| 閿欒璇锋眰 ID銆佽繜鍒扮‘璁ゃ€佽ˉ璁よ瘉鎴涓庣户缁繚娲?| [鍚姩鍜岃ˉ璁よ瘉鍚勮嚜鐨?ID 涓庢湡闄?路 vpn_v02.rs:356](../crates/foundation/core/src/vpn_v02.rs#L356) 路 [鍖归厤搴旂瓟鍚庣殑琛屼负 路 vpn_v02.rs:441](../crates/foundation/core/src/vpn_v02.rs#L441) |
| 瑙勫垯椤哄簭銆佺鐐瑰鐢ㄣ€侀槦鍒楁弧銆乀CP 鍥炴敹澶辫触 | [瑙勫垯鍖归厤 路 udp_policy.rs:558](../crates/foundation/core/src/udp_policy.rs#L558) 路 [瀹炰緥澶嶇敤 路 native_udp.rs:1986](../crates/app/client/src/native_udp.rs#L1986) 路 [闃熷垪楗卞拰涓庨『搴?路 udp_host.rs:1575](../crates/foundation/core/src/udp_host.rs#L1575) 路 [閫€褰瑰け璐?路 tcp.rs:705](../crates/app/client/src/native_udp/tcp.rs#L705) |
| 椹卞姩娓呯悊椤哄簭涓?CLI 閿欒 | [鍋滄銆佹敞閿€銆佸垹闄?路 main.rs:3499](../crates/app/client/src/main.rs#L3499) 路 [CLI 閫€鍑虹爜鐢ㄤ緥](../crates/app/client/tests/cli_exit_codes.rs) |

涓嬭鎴愬姛鍥炴敞浠ユ姤鏂囦负鍗曚綅锛屾瘡娆″惎鍔ㄥ師鐢?UDP 浼氳瘽鏃舵竻闆躲€傜姸鎬佺閬撴寜瀹為檯璺緞鎻愪緵 `direct_udp_replies_delivered_total`銆乣direct_dns_replies_delivered_total`銆乣tunnel_replies_delivered_total`锛圲DP锛屽惈闅ч亾 DNS锛夊拰 `tunnel_tcp_replies_delivered_total`銆傞┍鍔ㄦ帴鍙楀洖娉ㄥ悗瀵瑰簲璁℃暟鍔犱竴銆傛帶鍒跺抚鍜屽洖娉ㄥけ璐ヤ笉澧炲姞杩欎簺璁℃暟銆係DK 鍦ㄤ笅琛岀嚎绋嬪垱寤哄悗鍙戝竷杞彂灏辩华锛岄€€鍑烘椂绛夊緟涓嬭绾跨▼缁撴潫锛屽啀鎾ら攢椹卞姩瑙勫垯銆俒涓嬭缁熻鍜屽惎鍔ㄩ『搴廬(../crates/app/client/src/native_udp.rs) 路 [UDP 璺緞鍥炲綊](../crates/foundation/core/src/udp_host.rs#L1960)

## 鍏朵粬鍏ュ彛鍙婂叾涓?GUI 鐨勫叧绯?
- **寰呮満涓庤鍒欐煡璇€?* `--login-standby` 閫氳繃缁ф壙鐨勭閬撹鍙栧嚟鎹紝鐧诲綍鍚庣敱鐙珛绾跨▼鍚?`/v1/sdk/heartbeat` 涓婃姤锛岃褰?HTTP 鐘舵€併€佽秴鏃跺拰浼犺緭閿欒銆俙--check-game-rules` 鐧诲綍骞跺鐢ㄨ鍒欎笅杞介獙璇併€備袱鑰呯敱涓诲叆鍙ｇ洿鎺ュ垎娲俱€侴UI 浼氳瘽鐨勮妭鐐逛繚娲昏蛋涓婃枃鐨?UDP 鐘舵€佹満銆?[run_entry 路 main.rs:91](../crates/app/client/src/main.rs#L91) 路 [startup_pipe 路 control_plane.rs:111](../crates/app/client/src/control_plane.rs#L111) 路 [standby 路 control_plane.rs:336](../crates/app/client/src/control_plane.rs#L336) 路 [heartbeat_loop](../crates/app/client/src/control_plane/heartbeat.rs#L66) 路 [check_game_rules 路 control_plane.rs:278](../crates/app/client/src/control_plane.rs#L278)
- **椹卞姩涓庢寚瀹氫細璇濋獙璇併€?* 浠呬紶 DLL/SYS 涓や釜缁濆璺緞锛屽叆鍙ｈ幏寰楅┍鍔ㄤ簰鏂ラ攣銆佸垵濮嬪寲骞剁瓑寰?Enter 鍏抽棴銆傞檮鍔?JSON 鏃舵寜 PID銆佺鐐广€佺瓥鐣ャ€佺鍙戣褰曞拰妯″紡鍑嗗鍙楁帶 UDP锛屼細鎷掔粷宸查€€褰圭殑鏃у彈绠￠厤缃€係tableChaCha 棰勭暀鎸佷箙搴忓垪鍖洪棿锛孲VX1 鍙寚瀹氬唴灞?MTU銆傛枃鏈?TCP 閰嶇疆缁忚繃棰勬鍚庡洜鍘熺敓濂戠害灏氭湭楠岃瘉鑰岃繑鍥炴嫆缁濄€傛樉寮?`--lab-nfapi-udp` 璧板疄楠屽垎鏀€?[start_client 路 main.rs:157](../crates/app/client/src/main.rs#L157) 路 [validate_native_tcp_contract 路 main.rs:204](../crates/app/client/src/main.rs#L204) 路 [prepare 路 native_udp.rs:177](../crates/app/client/src/native_udp.rs#L177) 路 [reserve 路 stable_sequence.rs:14](../crates/app/client/src/native_udp/stable_sequence.rs#L14) 路 [lab_nfapi_udp 路 main.rs:262](../crates/app/client/src/main.rs#L262)
- **浠撳簱楠岃瘉銆?* 缁熶竴鍏ュ彛鎵ц鏂囨。妫€鏌ャ€佽剼鏈嚜娴嬨€佹牸寮忋€丷elease Clippy銆佹祴璇曞拰鏋勫缓銆傜湡瀹為┍鍔ㄥ強璺ㄧ楠屾敹鏈夊崟鐙叆鍙ｃ€傛湰鏂囦緷鎹綋鍓嶆簮鐮佸拰娴嬭瘯鐢ㄤ緥姊崇悊锛岀幇鍦鸿妭鐐广€侀┍鍔ㄥ拰娓告垙寰€杩旂殑楠屾敹鐘舵€佽鍔熻兘鍙拌处銆俒缁熶竴闂ㄧ](../scripts/verify.ps1) 路 [鍗忚涓?ABI 妫€鏌(../scripts/verify-design-freeze.ps1) 路 [椹卞姩楠屾敹](../scripts/verify-vm-acceptance.ps1) 路 [鍔熻兘鍙拌处](project-progress.md)


## 游戏规则缓存与版本更新

设计 v3。GUI 和 --connect 的本地整表按控制面、账号和游戏隔离，同一游戏的所有区服共享规则、用户修改和版本。启动加速优先使用本地配置，切换游戏独立存储。登录、签票和节点认证仍在线，--check-game-rules 在线检查。手动保存不提升线上版本。缓存与编辑按本节约定执行。

已确认使用单调递增的整数 rule_version 比较新旧。页面显示该版本，手动保存保持原值。revision 作为描述标识，schema_version 只表示格式版本。同版或线上更低使用本地完整配置。只有同一作用域内线上版本更高且新规则通过范围、格式、编译校验后，才原子替换整份配置，丢弃该范围内所有用户规则。失败保留原文件并显示原因。keepalive 通知留待后续。

2026-12-25 确认游戏级接口。GUI、--connect 和 --check-game-rules 共用 fetch_game_rules。响应必须含 schema_version 1、匹配请求的 game、无符号 64 位整数 rule_version 和 rules 数组。revision 可省略，提供时为 1–128 字节无控制字符的描述字符串。额外 area 字段不参与匹配。缺失或非法版本按 game_rules_schema 拒绝，不回退旧区服请求。保留原规则限制、身份校验及超时，签票仍按游戏和区服。版本由控制面单调递增。

控制面准备线程复用 login_cache.rs:154–178 的原子写入与当前用户 DPAPI。%LOCALAPPDATA%\SimpleVpnClient 下最多 16 组，每组一份不超过 64 KiB 的配置，线上响应仍限 16 KiB、64 条，手动最多 32 条。容量满时明确报错。验收覆盖首次启动、重启、跨范围隔离、同版与降版保留、高版整表替换、不可比较版本、损坏、更新失败及换代。参考 xacc-route-sdk 11292397ced041c84c6ab5b7e092952c33ca4f71 的 drivers/windows/netfilter/udp_session.go:1256–1276 仅缓存会话动作，不直接复用。
## 鏈満杩愮淮鍙?
### 杩炴帴蹇収瀵煎嚭 v1锛堝緟纭锛?
鐢辨祻瑙堝櫒浣跨敤宸茶璇佺殑鏈満浼氳瘽锛屽湪鐐瑰嚮鈥滃鍑?JSON鈥濇椂閲嶆柊璇诲彇涓€娆?`/api/status`銆傚鍑哄悓涓€浠ｇ殑鍏ㄩ儴宸茶褰曡繛鎺ワ紝涓嶉檺浜庡綋鍓嶇瓫閫夌粨鏋滐紝鏈€澶?4096 琛屻€? MiB銆傛枃浠跺寘鍚増鏈€侀噰鏍锋椂闂淬€佷細璇濅唬娆°€佷笁绉嶅姩浣滀笌鍗忚璁℃暟銆丟/L 缂栧彿銆佸瓧鑺傘€佹渶杩戠姸鎬併€侀仐婕忚鏁板拰闃熷垪鍙婇毀閬撴寚鏍囥€傜浉鍚?IP 鍦ㄥ崟涓枃浠朵腑浣跨敤鐩稿悓浠ｅ彿锛屼繚鐣欑鍙ｏ紝CS2銆丼team 涓庡凡鐭ユ祴璇曡繘绋嬩繚鐣欐枃浠跺悕锛屽叾浠栬繘绋嬬敤浠ｅ彿銆傜姝㈠鍑鸿璇佷俊鎭€佺敤鎴疯矾寰勩€佸師濮嬭浇鑽峰拰鍩熷悕銆傚彧鍦ㄧ敤鎴风偣鍑绘椂涓嬭浇鍒版湰鏈猴紝涓嶈嚜鍔ㄤ笂浼狅紝涓嶆柊澧炴湇鍔＄璺敱銆傞壌鏉冦€佽秴鏃躲€佹暟鎹牸寮忋€佸閲忔垨鎹唬妫€鏌ュけ璐ュ潎涓嶄骇鐢熸枃浠讹紝缃戦〉鏄剧ず閿欒锛屼笉鏀瑰彉鍒よ矾鍜屼細璇濄€傛祴璇曡鐩栫┖琛ㄣ€佺瓫閫夈€佷笁绫诲姩浣溿€佸閲忋€佽劚鏁忋€佸け璐ュ拰鎹唬銆?
绋嬪簭鍚姩鏃堕粯璁ょ粦瀹?`127.0.0.1:18080`銆傛祻瑙堝櫒璁块棶 `http://127.0.0.1:18080/` 鍚庤緭鍏ユ湰鏈鸿繍缁村瘑鐮併€傝姹傚繀椤诲寘鍚敮涓€鐨?Host锛屼富鏈哄悕涓?127.0.0.1 鎴?localhost锛岀鍙ｄ笌褰撳墠鐩戝惉涓€鑷淬€傝鐩戝惉鍙彁渚涙湰鏈鸿瘖鏂紝涓嶄緷璧栨帶鍒堕潰璐﹀彿銆傛帶鍒堕潰璐﹀彿浠嶅湪 SDK 涓荤獥鍙ｇ敤浜?`/v1/login`銆佸尯鏈嶇洰褰曞拰娓告垙瑙勫垯涓嬭浇銆?
Windows 涓荤獥鍙ｆ帴鍙楀懡浠?`ops`锛岄殢鍚庝緷娆¤鍙栫敤鎴峰悕鍜屾帺鐮佸瘑鐮併€傞€氳繃楠岃瘉鍚庡湪 IPv4 鍥炵幆鍦板潃鐢宠涓存椂绔彛锛孏UI 鏄剧ず鍙鍒剁殑娴忚鍣ㄥ湴鍧€銆傚湴鍧€鐗囨涓殑闅忔満鍑嵁鍙敤浜庢湰娆＄洃鍚紝娴忚鍣ㄤ娇鐢?Bearer 璁块棶 API銆傚彂閫?`ops stop` 鎴栧叧闂富绐楀彛浼氬叧闂洃鍚苟绛夊緟宸ヤ綔绾跨▼閫€鍑恒€?
缃戦〉姣忔璇锋眰瀹屾垚鍚庨棿闅?1.5 绉掗噰鏍枫€侴ET /api/status 澶嶇敤鐘舵€佺閬撶殑鐘舵€佹簮锛屼繚鐣欑閬撶殑 trace 娑堣垂鏉冦€倀raffic 瀛楁鍖呭惈褰撳墠浼氳瘽鑺傜偣銆佷唬娆°€佽繛鎺ヤ笌鏈湴瑙勫垯銆傛瘡浠ｆ渶澶氫繚鐣?4096 鏉¤繛鎺ヨ褰曪紝鍙娴嬪紑鍚悗鐨勫垽璺€傚揩鐓ц鍙栫珵浜夋垨璁板綍婊℃椂璺宠繃瑙傛祴锛宮issed 缁熻閬楁紡銆俇DP 鎸夎礋杞藉瓧鑺傜粺璁★紝浠ｇ悊 TCP 鎸夊唴灞?IP 鍖呯粺璁★紝鐩磋繛 TCP 鍙娴嬪垽璺€侴 缂栧彿涓烘帶鍒堕潰瑙勫垯鐨勯『搴忥紙浠?1 璧凤級锛孡 缂栧彿涓哄綋鍓嶄細璇濇柊澧炶鍒欑殑椤哄簭銆傞€熺巼鏉ヨ嚜鐩搁偦蹇収鐨勮娴嬪瓧鑺傚樊銆?
POST /api/proxy/{generation}/{id} 浠庤褰曠敓鎴愮簿纭埌杩涚▼銆佸崗璁拰杩滅 IP銆佺鍙ｇ殑浠ｇ悊瑙勫垯銆傛瘡浠ｆ渶澶?32 鏉★紝閲嶅娣诲姞骞傜瓑锛岃繃鏈熴€侀潪娉曡褰曟垨瀹归噺宸叉弧杩斿洖 HTTP 409銆傛柊瑙勫垯鍙敤浜庡悗缁柊娴侊紝浼樺厛淇濈暀闃绘柇瑁佸喅銆傚仠姝㈢綉椤靛悗瑙勫垯缁х画鐢熸晥锛屽仠姝㈠姞閫熷悗娓呯┖銆傜姸鎬佸強瑙勫垯鎺ュ彛瑕佹眰娴忚鍣ㄥ嚟鎹紝缂哄皯鍑嵁杩斿洖 HTTP 401銆?

## 进程关闭等待

绑定指定进程的原生 UDP 模式收到退出事件后，端点退役宽限从 2 秒改为 500 ms，已清空则立即退出，逾期仍返回 native_udp_missing_endpoint_close。桌面端收到 WM_CLOSE 即通知数据面停止，随后等待运维线程和心跳回收。运维连接读取按最多 500 ms 一次检查关闭标记，请求总时限仍为 2 秒。500 ms 不作为强制结束进程或跳过驱动、网络和线程清理的截止时间。
