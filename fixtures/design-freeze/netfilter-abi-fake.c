/* 使用固定 vendor 头文件生成隔离 DLL，不调用系统服务或驱动。 */
#define _C_API
#define _NFAPI_STATIC_LIB
#include <winsock2.h>
#include <windows.h>
#include "nfapi.h"

static NF_EventHandler *events;
static NF_IPEventHandler *ip_events;
static unsigned char remote[NF_MAX_ADDRESS_LENGTH] = {2, 0, 0x69, 0x87, 192, 0, 2, 2};
static NF_UDP_OPTIONS options = {5, 1, {77}};
static char payload[] = {'a', 'b', 'c'};
static const ENDPOINT_ID endpoint = 0x100000063ULL;
static unsigned char tcp_syn[40] = {
    0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0,
    192, 0, 2, 20, 192, 0, 2, 2,
    156, 65, 0x69, 0x87, 0, 0, 0, 0,
    0, 0, 0, 0, 0x50, 2
};
static NF_IP_PACKET_OPTIONS ip_options = {2, 20, 0, 1, 0, 0};

NF_STATUS NFAPI_CC nf_registerDriver(const char *name)
{
    return name != NULL ? NF_STATUS_SUCCESS : NF_STATUS_FAIL;
}

NF_STATUS NFAPI_CC nf_unRegisterDriver(const char *name)
{
    return name != NULL && events == NULL ? NF_STATUS_SUCCESS : NF_STATUS_FAIL;
}

NF_STATUS NFAPI_CC nf_init(const char *name, NF_EventHandler *handler)
{
    if (name == NULL || handler == NULL || events != NULL)
        return NF_STATUS_FAIL;
    events = handler;
    events->threadStart();
    return NF_STATUS_SUCCESS;
}

void NFAPI_CC nf_setIPEventHandler(NF_IPEventHandler *handler)
{
    ip_events = handler;
    if (handler != NULL)
        handler->ipSend(NULL, 0, NULL);
}

int NFAPI_CC fake_emit_tcp(void)
{
    if (events == NULL || ip_events == NULL)
        return 0;
    ip_events->ipSend((const char *)tcp_syn, sizeof(tcp_syn), &ip_options);
    return 1;
}

int NFAPI_CC fake_emit_udp(void)
{
    unsigned char callback_address[NF_MAX_ADDRESS_LENGTH] = {2, 0, 0x69, 0x87, 192, 0, 2, 2};
    NF_UDP_OPTIONS callback_options = {5, 1, {77}};
    char callback_payload[] = {'a', 'b', 'c'};
    if (events == NULL)
        return 0;
    events->udpSend(endpoint, callback_address, callback_payload,
                    sizeof(callback_payload), &callback_options);
    /* 负长度和空参数只用于验证测试回调先拒绝再借用。 */
    events->udpSend(endpoint, NULL, NULL, -1, NULL);
    /* 空缓冲区的零长度必须与合法的非空负载区分。 */
    events->udpSend(endpoint, callback_address, NULL, 0, &callback_options);
    return 3;
}

void NFAPI_CC nf_free(void)
{
    if (events != NULL) {
        events->udpReceive(endpoint, remote, payload, sizeof(payload), &options);
        events->threadEnd();
        events = NULL;
        ip_events = NULL;
    }
}

NF_STATUS NFAPI_CC nf_ipPostReceive(const char *data, int len, PNF_IP_PACKET_OPTIONS opts)
{
    if (events == NULL)
        return NF_STATUS_NOT_INITIALIZED;
    if (data == NULL || len != sizeof(tcp_syn) || opts == NULL ||
        opts->ip_family != 2 || opts->ipHeaderSize != 20 || opts->interfaceIndex != 1 ||
        data[9] != 6 || (unsigned char)data[16] != 192 || data[19] != 20 ||
        (unsigned char)data[22] != 156 || data[23] != 65 || data[33] != 0x14)
        return NF_STATUS_FAIL;
    return NF_STATUS_SUCCESS;
}

NF_STATUS NFAPI_CC nf_udpPostSend(
    ENDPOINT_ID id, const unsigned char *address, const char *data, int len, PNF_UDP_OPTIONS opts)
{
    if (events == NULL)
        return NF_STATUS_NOT_INITIALIZED;
    if (id != endpoint)
        return NF_STATUS_INVALID_ENDPOINT_ID;
    if (address == NULL || data == NULL || opts == NULL || len != sizeof(payload))
        return NF_STATUS_FAIL;
    if (address[0] != 2 || address[2] != 0x69 || address[7] != 2 ||
        data[0] != 'a' || data[1] != 'b' || data[2] != 'c' ||
        opts->flags != 5 || opts->optionsLength != 1 || opts->options[0] != 77)
        return NF_STATUS_FAIL;
    return NF_STATUS_SUCCESS;
}

NF_STATUS NFAPI_CC nf_udpPostReceive(
    ENDPOINT_ID id, const unsigned char *address, const char *data, int len, PNF_UDP_OPTIONS opts)
{
    return nf_udpPostSend(id, address, data, len, opts);
}
