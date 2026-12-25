/* Future driver-ABI design fixture; not part of the S0 environment gate. */
#define _C_API
#define WIN32

#include <winsock2.h>
#include <windows.h>
#include <stddef.h>

#include "nfapi.h"

#define ABI_ASSERT(name, expression) typedef char abi_assert_##name[(expression) ? 1 : -1]

ABI_ASSERT(endpoint_id_size, sizeof(ENDPOINT_ID) == 8);
ABI_ASSERT(endpoint_id_align, __alignof(ENDPOINT_ID) == 8);

ABI_ASSERT(rule_size, sizeof(NF_RULE) == 83);
ABI_ASSERT(rule_align, __alignof(NF_RULE) == 1);
ABI_ASSERT(rule_protocol, offsetof(NF_RULE, protocol) == 0);
ABI_ASSERT(rule_process_id, offsetof(NF_RULE, processId) == 4);
ABI_ASSERT(rule_direction, offsetof(NF_RULE, direction) == 8);
ABI_ASSERT(rule_local_port, offsetof(NF_RULE, localPort) == 9);
ABI_ASSERT(rule_remote_port, offsetof(NF_RULE, remotePort) == 11);
ABI_ASSERT(rule_ip_family, offsetof(NF_RULE, ip_family) == 13);
ABI_ASSERT(rule_local_ip, offsetof(NF_RULE, localIpAddress) == 15);
ABI_ASSERT(rule_local_mask, offsetof(NF_RULE, localIpAddressMask) == 31);
ABI_ASSERT(rule_remote_ip, offsetof(NF_RULE, remoteIpAddress) == 47);
ABI_ASSERT(rule_remote_mask, offsetof(NF_RULE, remoteIpAddressMask) == 63);
ABI_ASSERT(rule_filtering_flag, offsetof(NF_RULE, filteringFlag) == 79);

ABI_ASSERT(tcp_info_size, sizeof(NF_TCP_CONN_INFO) == 67);
ABI_ASSERT(tcp_info_align, __alignof(NF_TCP_CONN_INFO) == 1);
ABI_ASSERT(tcp_info_filtering_flag, offsetof(NF_TCP_CONN_INFO, filteringFlag) == 0);
ABI_ASSERT(tcp_info_process_id, offsetof(NF_TCP_CONN_INFO, processId) == 4);
ABI_ASSERT(tcp_info_direction, offsetof(NF_TCP_CONN_INFO, direction) == 8);
ABI_ASSERT(tcp_info_ip_family, offsetof(NF_TCP_CONN_INFO, ip_family) == 9);
ABI_ASSERT(tcp_info_local, offsetof(NF_TCP_CONN_INFO, localAddress) == 11);
ABI_ASSERT(tcp_info_remote, offsetof(NF_TCP_CONN_INFO, remoteAddress) == 39);

ABI_ASSERT(udp_info_size, sizeof(NF_UDP_CONN_INFO) == 34);
ABI_ASSERT(udp_info_align, __alignof(NF_UDP_CONN_INFO) == 1);
ABI_ASSERT(udp_info_process_id, offsetof(NF_UDP_CONN_INFO, processId) == 0);
ABI_ASSERT(udp_info_ip_family, offsetof(NF_UDP_CONN_INFO, ip_family) == 4);
ABI_ASSERT(udp_info_local, offsetof(NF_UDP_CONN_INFO, localAddress) == 6);
ABI_ASSERT(ipv4_family, AF_INET == 2);
ABI_ASSERT(ipv4_sockaddr_size, sizeof(struct sockaddr_in) == 16);
ABI_ASSERT(ipv4_sockaddr_family, offsetof(struct sockaddr_in, sin_family) == 0);
ABI_ASSERT(ipv4_sockaddr_port, offsetof(struct sockaddr_in, sin_port) == 2);
ABI_ASSERT(ipv4_sockaddr_addr, offsetof(struct sockaddr_in, sin_addr) == 4);

ABI_ASSERT(udp_request_size, sizeof(NF_UDP_CONN_REQUEST) == 66);
ABI_ASSERT(udp_request_align, __alignof(NF_UDP_CONN_REQUEST) == 1);
ABI_ASSERT(udp_request_filtering_flag, offsetof(NF_UDP_CONN_REQUEST, filteringFlag) == 0);
ABI_ASSERT(udp_request_process_id, offsetof(NF_UDP_CONN_REQUEST, processId) == 4);
ABI_ASSERT(udp_request_ip_family, offsetof(NF_UDP_CONN_REQUEST, ip_family) == 8);
ABI_ASSERT(udp_request_local, offsetof(NF_UDP_CONN_REQUEST, localAddress) == 10);
ABI_ASSERT(udp_request_remote, offsetof(NF_UDP_CONN_REQUEST, remoteAddress) == 38);

ABI_ASSERT(udp_options_size, sizeof(NF_UDP_OPTIONS) == 9);
ABI_ASSERT(udp_options_align, __alignof(NF_UDP_OPTIONS) == 1);
ABI_ASSERT(udp_options_flags, offsetof(NF_UDP_OPTIONS, flags) == 0);
ABI_ASSERT(udp_options_length, offsetof(NF_UDP_OPTIONS, optionsLength) == 4);
ABI_ASSERT(udp_options_data, offsetof(NF_UDP_OPTIONS, options) == 8);

ABI_ASSERT(ip_options_size, sizeof(NF_IP_PACKET_OPTIONS) == 22);
ABI_ASSERT(ip_options_align, __alignof(NF_IP_PACKET_OPTIONS) == 1);
ABI_ASSERT(ip_options_family, offsetof(NF_IP_PACKET_OPTIONS, ip_family) == 0);
ABI_ASSERT(ip_options_header_size, offsetof(NF_IP_PACKET_OPTIONS, ipHeaderSize) == 2);
ABI_ASSERT(ip_options_compartment, offsetof(NF_IP_PACKET_OPTIONS, compartmentId) == 6);
ABI_ASSERT(ip_options_interface, offsetof(NF_IP_PACKET_OPTIONS, interfaceIndex) == 10);
ABI_ASSERT(ip_options_subinterface, offsetof(NF_IP_PACKET_OPTIONS, subInterfaceIndex) == 14);
ABI_ASSERT(ip_options_flags, offsetof(NF_IP_PACKET_OPTIONS, flags) == 18);

ABI_ASSERT(event_handler_size, sizeof(NF_EventHandler) == 128);
ABI_ASSERT(event_handler_align, __alignof(NF_EventHandler) == 1);
ABI_ASSERT(udp_created_slot, offsetof(NF_EventHandler, udpCreated) == 72);
ABI_ASSERT(udp_connect_request_slot, offsetof(NF_EventHandler, udpConnectRequest) == 80);
ABI_ASSERT(udp_closed_slot, offsetof(NF_EventHandler, udpClosed) == 88);
ABI_ASSERT(udp_receive_slot, offsetof(NF_EventHandler, udpReceive) == 96);
ABI_ASSERT(udp_send_slot, offsetof(NF_EventHandler, udpSend) == 104);
ABI_ASSERT(udp_can_receive_slot, offsetof(NF_EventHandler, udpCanReceive) == 112);
ABI_ASSERT(udp_can_send_slot, offsetof(NF_EventHandler, udpCanSend) == 120);
ABI_ASSERT(ip_event_handler_size, sizeof(NF_IPEventHandler) == 16);
ABI_ASSERT(ip_event_handler_align, __alignof(NF_IPEventHandler) == 1);

ABI_ASSERT(max_address_length, NF_MAX_ADDRESS_LENGTH == 28);
ABI_ASSERT(direction_in, NF_D_IN == 1);
ABI_ASSERT(direction_out, NF_D_OUT == 2);
ABI_ASSERT(allow_flag, NF_ALLOW == 0);
ABI_ASSERT(block_flag, NF_BLOCK == 1);
ABI_ASSERT(pend_flag, NF_PEND_CONNECT_REQUEST == 64);
ABI_ASSERT(filter_flag, NF_FILTER == 2);
ABI_ASSERT(connect_request_flag, NF_INDICATE_CONNECT_REQUESTS == 16);
ABI_ASSERT(ip_packet_flag, NF_FILTER_AS_IP_PACKETS == 128);
ABI_ASSERT(success_status, NF_STATUS_SUCCESS == 0);

typedef NF_STATUS (__cdecl *expected_nf_init)(const char *, NF_EventHandler *);
typedef NF_STATUS (__cdecl *expected_nf_register)(const char *);
/* The fixed C header uses an empty parameter list. The documented call is nf_free(). */
typedef void (__cdecl *expected_nf_free)();
typedef void (__cdecl *expected_nf_set_ip_handler)(NF_IPEventHandler *);
typedef NF_STATUS (__cdecl *expected_nf_set_rules)(PNF_RULE, int);
typedef NF_STATUS (__cdecl *expected_nf_tcp_complete)(ENDPOINT_ID, PNF_TCP_CONN_INFO);
typedef NF_STATUS (__cdecl *expected_nf_ip_post)(const char *, int, PNF_IP_PACKET_OPTIONS);
typedef void (__cdecl *expected_nf_set_options)(DWORD, DWORD);
typedef NF_STATUS (__cdecl *expected_nf_udp_post)(
    ENDPOINT_ID, const unsigned char *, const char *, int, PNF_UDP_OPTIONS);
typedef NF_STATUS (__cdecl *expected_nf_udp_get_info)(ENDPOINT_ID, PNF_UDP_CONN_INFO);
typedef NF_STATUS (__cdecl *expected_nf_udp_complete)(ENDPOINT_ID, PNF_UDP_CONN_REQUEST);
typedef void (__cdecl *expected_udp_info_callback)(ENDPOINT_ID, PNF_UDP_CONN_INFO);
typedef void (__cdecl *expected_udp_request_callback)(ENDPOINT_ID, PNF_UDP_CONN_REQUEST);
typedef void (__cdecl *expected_udp_buffer_callback)(
    ENDPOINT_ID, const unsigned char *, const char *, int, PNF_UDP_OPTIONS);
typedef void (__cdecl *expected_udp_ready_callback)(ENDPOINT_ID);

static void check_function_signatures(const NF_EventHandler *handler)
{
    expected_nf_init const init_function = &nf_init;
    expected_nf_register const register_function = &nf_registerDriver;
    expected_nf_register const unregister_function = &nf_unRegisterDriver;
    expected_nf_free const free_function = &nf_free;
    expected_nf_set_ip_handler const set_ip_function = &nf_setIPEventHandler;
    expected_nf_set_rules const set_rules_function = &nf_setRules;
    expected_nf_tcp_complete const complete_tcp_function = &nf_completeTCPConnectRequest;
    expected_nf_ip_post const post_ip_function = &nf_ipPostReceive;
    expected_nf_set_options const options_function = &nf_setOptions;
    expected_nf_udp_post const post_send_function = &nf_udpPostSend;
    expected_nf_udp_post const post_receive_function = &nf_udpPostReceive;
    expected_nf_udp_get_info const get_info_function = &nf_getUDPConnInfo;
    expected_nf_udp_complete const complete_function = &nf_completeUDPConnectRequest;
    expected_udp_info_callback const created = handler->udpCreated;
    expected_udp_info_callback const closed = handler->udpClosed;
    expected_udp_request_callback const connect_request = handler->udpConnectRequest;
    expected_udp_buffer_callback const receive = handler->udpReceive;
    expected_udp_buffer_callback const send = handler->udpSend;
    expected_udp_ready_callback const can_receive = handler->udpCanReceive;
    expected_udp_ready_callback const can_send = handler->udpCanSend;
    (void)init_function;
    (void)register_function;
    (void)unregister_function;
    (void)free_function;
    (void)set_ip_function;
    (void)set_rules_function;
    (void)complete_tcp_function;
    (void)post_ip_function;
    (void)options_function;
    (void)post_send_function;
    (void)post_receive_function;
    (void)get_info_function;
    (void)complete_function;
    (void)created;
    (void)closed;
    (void)connect_request;
    (void)receive;
    (void)send;
    (void)can_receive;
    (void)can_send;
}
