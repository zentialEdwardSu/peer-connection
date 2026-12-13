// A headless GTK controller test. All requests travel through a real seqpacket
// pair.
#define main desktop_entry
#include "main.c"
#undef main
#include <assert.h>
static int mock;
static void event(const char *s) {
  assert(send(mock, s, strlen(s), 0) == (ssize_t)strlen(s));
  assert(packet_ready(NULL, G_IO_IN, NULL));
}
static Packet p;
static void read_request(const char *op) {
  ssize_t n = recv(mock, p.data, LIMIT, MSG_DONTWAIT);
  assert(n > 0 && parse(&p, (size_t)n));
  assert(!strcmp(STR(&p, "op"), op) && number(&p, "id") == sequence);
}
int main(void) {
  int ends[2];
  assert(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, ends) == 0);
  channel = ends[0];
  mock = ends[1];
  event("{\"v\":1,\"gen\":0,\"event\":\"hello\"}");
  CLICK(LAN);
  read_request("discover");
  assert(!strcmp(STR(&p, "network"), "lan"));
  event("{\"v\":1,\"gen\":1,\"event\":\"scanning\",\"network\":\"lan\"}");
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
  puts("PASS PIN and deadline");
  event("{\"v\":1,\"gen\":1,\"event\":\"session\",\"carrier\":\"tcp\"}");
  event("{\"v\":1,\"gen\":1,\"event\":\"text\",\"text\":\"近传\\nhello\"}");
  assert(u.page == SESSION && u.history == 1 &&
         strstr(u.messages[0], "\nhello"));
  char escaped[100];
  assert(escape("a\n\"\\", escaped, sizeof(escaped)));
  assert(command("text", ",\"text\":\"%s\"", escaped));
  read_request("text");
  assert(!strcmp(STR(&p, "text"), "a\n\"\\"));
  puts("PASS text and escaping");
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
  Packet bad;
  strcpy(bad.data, "{\"v\":1,\"v\":2}");
  assert(!parse(&bad, strlen(bad.data)));
  char big[LIMIT + 2] = {0};
  assert(send(mock, big, sizeof(big), 0) == sizeof(big));
  assert(receive_packet(&p) == -1);
  puts("PASS duplicate and oversized packets");
  CLICK(EXIT);
  read_request("shutdown");
  event("{\"v\":1,\"gen\":1,\"event\":\"closed\"}");
  assert(u.done);
  clear_chat();
  close(channel);
  close(mock);
  puts("PASS orderly shutdown");
  return 0;
}
