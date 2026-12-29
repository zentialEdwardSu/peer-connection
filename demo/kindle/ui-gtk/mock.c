// A headless GTK controller test. All requests travel through a real seqpacket
// pair.
#define main desktop_entry
#include "main.c"
#undef main
// Some optimizing cross compilers define NDEBUG. Keep the checks and
// the socket operations inside the harness assertions enabled.
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
static int mock;
static void event(const char *s) {
  assert(send(mock, s, strlen(s), 0) == (ssize_t)strlen(s));
  assert(packet_ready(NULL, G_IO_IN, NULL));
}
static Packet p;
static Number last_request;
static void read_request(const char *op) {
  ssize_t n = recv(mock, p.data, LIMIT, MSG_DONTWAIT);
  assert(n > 0 && parse(&p, (size_t)n));
  assert(!strcmp(STR(&p, "op"), op) && number(&p, "id") == ++last_request);
}
int main(void) {
  int ends[2];
  assert(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, ends) == 0);
  channel = ends[0];
  mock = ends[1];
  event("{\"v\":1,\"gen\":0,\"event\":\"hello\"}");
  event("{\"v\":1,\"gen\":0,\"event\":\"idle\"}");
  read_request("discover");
  assert(!*STR(&p, "network"));
  event("{\"v\":1,\"gen\":0,\"event\":\"overlay\",\"enabled\":false,"
        "\"starting\":true}");
  CLICK(OVERLAY);
  assert(!u.overlay_ready);
  event("{\"v\":1,\"gen\":0,\"event\":\"overlay\",\"enabled\":true,"
        "\"starting\":false}");
  CLICK(OVERLAY);
  read_request("overlay");
  assert(!YES(&p, "enabled") && u.overlay_enabled);
  event("{\"v\":1,\"gen\":0,\"event\":\"overlay\",\"enabled\":false,"
        "\"starting\":false}");
  CLICK(OVERLAY);
  read_request("overlay");
  assert(YES(&p, "enabled") && !u.overlay_enabled);
  event("{\"v\":1,\"gen\":0,\"event\":\"overlay\",\"enabled\":true,"
        "\"starting\":false}");
  assert(u.page == DISCOVER && u.overlay_enabled);
  puts("PASS integrated overlay toggle waits for service state");
  event("{\"v\":1,\"gen\":1,\"event\":\"scanning\"}");
  event("{\"v\":1,\"gen\":1,\"event\":\"recent\",\"total\":28893708288,"
        "\"free\":16564199424,\"available\":true}");
  event("{\"v\":1,\"gen\":1,\"event\":\"recent_row\",\"name\":\"课堂讲义.pdf\","
        "\"received\":false,\"result\":\"sent\",\"size\":3766838,\"time\":"
        "1707721990,\"peer\":\"Windows\"}");
  assert(u.capacity > u.free_bytes && u.recent_n == 1 &&
         !strcmp(u.recent[0].outcome, "已发送"));
  CLICK(RECENT_ROW);
  assert(u.page == HISTORY_DETAIL && u.tab == TRANSFERS);
  CLICK(NAV_BACK);
  assert(u.page == DISCOVER);
  CLICK(TAB_ROW + PAIRED);
  read_request("paired");
  event("{\"v\":1,\"gen\":1,\"event\":\"peers\",\"page\":0,\"more\":false}");
  event("{\"v\":1,\"gen\":1,\"event\":\"peer\",\"name\":\"Windows\",\"peer\":"
        "\"0123456789012345678901234567890101234567890123456789012345678901\","
        "\"auto\":true}");
  event("{\"v\":1,\"gen\":1,\"event\":\"peer\",\"name\":\"Android\",\"peer\":"
        "\"1098765432109876543210987654321010987654321098765432109876543210\","
        "\"auto\":false}");
  event("{\"v\":1,\"gen\":1,\"event\":\"scanning\"}");
  assert(u.tab == PAIRED && u.page == PEERS && u.peers_n == 2);
  u.scan_begin = 0;
  assert(!strcmp(presence(u.peers[0].peer), "离线"));
  event(
      "{\"v\":1,\"gen\":1,\"event\":\"candidate\",\"row\":1,\"enabled\":true,"
      "\"paired\":true,\"name\":\"Windows\",\"peer\":"
      "\"0123456789012345678901234567890101234567890123456789012345678901\"}");
  event(
      "{\"v\":1,\"gen\":1,\"event\":\"candidate\",\"row\":2,\"enabled\":true,"
      "\"paired\":true,\"name\":\"Windows\",\"route\":\"Wi-Fi 直连\",\"peer\":"
      "\"0123456789012345678901234567890101234567890123456789012345678901\"}");
  assert(u.online_count == 1);
  CLICK(PEER_ROW);
  CLICK(CONNECT_PAIRED);
  assert(u.page == DISCOVER);
  assert(!strcmp(u.nearby[1].route, "Wi-Fi 直连"));
  CLICK(NEAR_ROW + 1);
  read_request("select");
  assert(number(&p, "row") == 2);
  event("{\"v\":1,\"gen\":1,\"event\":\"candidate_lost\",\"row\":2}");
  assert(u.nearby[0].id == 1 && u.online_count == 1);
  puts("PASS multiple transports require explicit selection and retain surviving handles");
  assert(!strcmp(presence(u.peers[0].peer), "在线"));
  CLICK(ADD_PEER);
  assert(u.page == DISCOVER);
  go(PEERS);
  assert(!strcmp(presence(u.peers[1].peer), "离线"));
  CLICK(PEER_ROW);
  CLICK(CONNECT_PAIRED);
  read_request("select");
  assert(number(&p, "row") == 1);
  event("{\"v\":1,\"gen\":1,\"event\":\"candidate_lost\",\"row\":1}");
  assert(!strcmp(presence(u.peers[0].peer), "离线"));
  assert(!u.online_count);
  CLICK(TAB_ROW + TRANSFERS);
  assert(u.page == DISCOVER);
  CLICK(REFRESH);
  read_request("discover");
  assert(!*STR(&p, "network"));
  puts("PASS side tabs, recent transfers, presence and route-free discovery");
  event("{\"v\":1,\"gen\":1,\"event\":\"scanning\",\"discovery_only\":true}");
  event("{\"v\":1,\"gen\":1,\"event\":\"candidate\",\"row\":3,\"enabled\":false,"
        "\"name\":\"Phone\",\"route\":\"此版本无蓝牙传输\"}");
  assert(!strcmp(u.feedback, DISCOVERY_NOTE));
  assert(u.nearby[0].used && !u.nearby[0].enabled);
  CLICK(NEAR_ROW);
  char ignored;
  assert(recv(mock, &ignored, 1, MSG_DONTWAIT) < 0 && errno == EAGAIN);
  event("{\"v\":1,\"gen\":1,\"event\":\"scanning\",\"discovery_only\":false}");
  assert(!u.discovery_only && !*u.feedback);
  puts("PASS BLE-only observations are visible and cannot connect");
  event("{\"v\":1,\"gen\":1,\"event\":\"candidate\",\"row\":7,\"enabled\":true,"
        "\"name\":\"A\\\"B\"}");
  event("{\"v\":1,\"gen\":0,\"event\":\"candidate_lost\",\"row\":7}");
  CLICK(NEAR_ROW);
  read_request("select");
  assert(number(&p, "row") == 7 && number(&p, "gen") == 1);
  puts("PASS discovery and stale generation");
  event("{\"v\":1,\"gen\":1,\"event\":\"pin\",\"seconds\":59}");
  for (int i = 0; i < 6; i++)
    CLICK(DIGIT + i);
  CLICK(REVEAL);
  assert(u.show_pin);
  CLICK(SUBMIT);
  read_request("pin");
  assert(!strcmp(STR(&p, "code"), "012345") && !*u.pin && !u.show_pin);
  event("{\"v\":1,\"gen\":1,\"event\":\"pin\",\"seconds\":1}");
  CLICK(DIGIT + 7);
  u.expiry = 1;
  tick(NULL);
  read_request("cancel");
  assert(!*u.pin);
  event("{\"v\":1,\"gen\":1,\"event\":\"display_pin\",\"seconds\":59,\"code\":"
        "\"032319\"}");
  assert(u.page == PIN && u.display_pin);
  CLICK(DIGIT + 7);
  assert(!*u.pin);
  CLICK(NAV_BACK);
  read_request("cancel");
  assert(!u.display_pin && !u.expiry);
  puts("PASS both PIN roles and deadline");
  event("{\"v\":1,\"gen\":1,\"event\":\"session\",\"carrier\":\"tcp\"}");
  assert(u.page == SESSION);
  CLICK(PICK);
  read_request("browse");
  event("{\"v\":1,\"gen\":1,\"event\":\"files\",\"page\":0,\"more\":true}");
  event("{\"v\":1,\"gen\":1,\"event\":\"file_row\",\"row\":22,\"directory\":"
        "false,\"name\":\"demo.pdf\"}");
  CLICK(BOOK_ROW);
  CLICK(SEND);
  read_request("send_book");
  assert(number(&p, "row") == 22);
  event("{\"v\":1,\"gen\":1,\"event\":\"file_offer\",\"transfer\":"
        "\"01234567890123456789012345678901\",\"name\":\"a.pdf\",\"size\":12}");
  CLICK(ACCEPT);
  read_request("accept");
  assert(!*u.ticket);
  event("{\"v\":1,\"gen\":1,\"event\":\"file_progress\",\"bytes\":7,\"size\":"
        "12}");
  assert(u.percent == 58 && u.active_transfer);
  event("{\"v\":1,\"gen\":1,\"event\":\"file_progress\",\"bytes\":12,\"size\":"
        "12}");
  assert(u.percent == 100);
  CLICK(CANCEL);
  read_request("cancel");
  puts("PASS file handles and incoming consent");
  event("{\"v\":1,\"gen\":1,\"event\":\"file_offer\",\"transfer\":"
        "\"01234567890123456789012345678901\",\"name\":\"b.pdf\",\"size\":12}");
  event("{\"v\":1,\"gen\":1,\"event\":\"error\",\"message\":\"busy\"}");
  assert(*u.ticket);
  event("{\"v\":1,\"gen\":1,\"event\":\"file_error\",\"message\":\"expired\"}");
  assert(!*u.ticket);
  puts("PASS only terminal file errors clear a pending offer");
  CLICK(HISTORY_LIST);
  read_request("history");
  event("{\"v\":1,\"gen\":1,\"event\":\"history\",\"page\":0,\"more\":true}");
  event("{\"v\":1,\"gen\":1,\"event\":\"history_row\",\"name\":\"a.pdf\","
        "\"peer\":\"PC\",\"received\":true,\"size\":12,\"time\":100,\"result\":"
        "\"saved\"}");
  assert(u.page == HISTORY && u.history_n == 1 &&
         strstr(u.history_data[0].label, "a.pdf"));
  CLICK(HISTORY_ROW);
  assert(u.page == HISTORY_DETAIL);
  CLICK(HISTORY_BACK);
  CLICK(NEXT);
  read_request("history");
  assert(number(&p, "page") == 1);
  CLICK(HISTORY_CLEAR);
  CLICK(HISTORY_CLEAR);
  read_request("clear_history");
  puts("PASS history page, details and clearing");
  event("{\"v\":1,\"gen\":1,\"event\":\"peers\",\"page\":0,\"more\":false}");
  event("{\"v\":1,\"gen\":1,\"event\":\"peer\",\"name\":\"PC\",\"peer\":"
        "\"0123456789012345678901234567890101234567890123456789012345678901\","
        "\"auto\":false}");
  CLICK(PEER_ROW);
  assert(u.page == DETAIL);
  CLICK(AUTO_RECEIVE);
  read_request("auto_receive");
  assert(YES(&p, "enabled"));
  puts("PASS identity-bound automatic receipt");
  event("{\"v\":1,\"gen\":1,\"event\":\"export\",\"name\":\"test.pdf\","
        "\"pages\":30}");
  assert(u.export_pending && u.export_pages == 30 && u.page == SESSION);
  CLICK(PICK);
  read_request("send_export");
  event("{\"v\":1,\"gen\":1,\"event\":\"export_warning\",\"pages\":\"12\","
        "\"unlocated\":1}");
  assert(u.page == EXPORT_CONFIRM && u.warn_total == 1);
  assert(strstr(u.warnings[0], "12") && strstr(u.warnings[0], "1 处"));
  warnings("101, 103, 105, 107, 109, 111, 113, 115, 117, 119, 121, 123, 125, "
           "127, 129, 131, 133, 135, 137, 139, 141, 143, 145, 147, 149, 151",
           2);
  assert(u.warn_total == 2 && !u.warn_page);
  CLICK(PREVIOUS);
  assert(!u.warn_page);
  CLICK(NEXT);
  CLICK(NEXT);
  assert(u.warn_page == 1 && strstr(u.warnings[1], "151") &&
         strstr(u.warnings[1], "2 处"));
  CLICK(PREVIOUS);
  assert(u.warn_page == 0);
  puts("PASS multiple damaged pages and page navigation");
  CLICK(EXPORT_ALLOW);
  read_request("confirm_export");
  assert(YES(&p, "allow"));
  event("{\"v\":1,\"gen\":1,\"event\":\"file_sent\",\"name\":\"test.pdf\"}");
  assert(!u.export_pending);
  puts("PASS entire document export and damaged page decision");
  event("{\"v\":1,\"gen\":1,\"event\":\"export\",\"name\":\"Book\",\"pages\":0,"
        "\"mode\":\"book\"}");
  assert(u.export_pending && u.export_book);
  CLICK(EXPORT_SUMMARY);
  read_request("send_export");
  assert(!strcmp(STR(&p, "mode"), "summary"));
  event("{\"v\":1,\"gen\":1,\"event\":\"export_error\",\"message\":\"expired\","
        "\"reset\":true}");
  assert(!u.export_pending && !u.export_book && !u.active_transfer);
  event("{\"v\":1,\"gen\":1,\"event\":\"export\",\"name\":\"Book\",\"pages\":0,"
        "\"mode\":\"book\"}");
  CLICK(PICK);
  read_request("send_export");
  assert(!strcmp(STR(&p, "mode"), "book"));
  puts("PASS whole-flowing-book and annotation-summary export selection/reset");

  event("{\"v\":1,\"gen\":1,\"event\":\"export_queued\"}");
  assert(!u.export_pending && !u.export_book && u.active_transfer);
  event(
      "{\"v\":1,\"gen\":1,\"event\":\"file_error\",\"message\":\"rejected\"}");
  assert(!u.export_pending && !u.active_transfer);
  puts("PASS rejected PDF cannot leave a stale selection");

  event("{\"v\":1,\"gen\":1,\"event\":\"export\",\"name\":\"notes.pdf\","
        "\"pages\":15}");
  CLICK(CHANGE_TARGET);
  read_request("disconnect");
  event("{\"v\":1,\"gen\":1,\"event\":\"idle\"}");
  read_request("discover");
  assert(u.page == DISCOVER && u.export_pending);
  event("{\"v\":1,\"gen\":2,\"event\":\"session\",\"name\":\"Android\"}");
  assert(u.page == SESSION && !strcmp(u.connected_name, "Android") &&
         u.export_pending);
  CLICK(PICK);
  read_request("send_export");
  event("{\"v\":1,\"gen\":2,\"event\":\"export_warning\",\"pages\":\"2\"}");
  CLICK(EXPORT_REJECT);
  read_request("confirm_export");
  assert(!YES(&p, "allow"));
  puts("PASS change recipient and cancel damaged export");
  Packet bad;
  strcpy(bad.data, "{\"v\":1,\"v\":2}");
  assert(!parse(&bad, strlen(bad.data)));
  char big[LIMIT + 2] = {0};
  assert(send(mock, big, sizeof(big), 0) == sizeof(big));
  assert(receive_packet(&p) == -1);
  puts("PASS duplicate and oversized packets");
  CLICK(EXIT);
  assert(u.done && recv(mock, p.data, LIMIT, MSG_DONTWAIT) < 0 &&
         errno == EAGAIN);
  close(channel);
  close(mock);
  puts("PASS UI closes independently");
  return 0;
}
