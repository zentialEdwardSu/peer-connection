#define _GNU_SOURCE
#include "gtk_abi.h"
#include "packet.h"
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <sys/wait.h>
#include <time.h>

#define TITLE "L:A_N:application_ID:com.betterhv.peer.transferdemo_PC:T"
#define ROWS 12
#define NEAR 8
#define HISTORY 50
typedef GtkWidget W;
enum page { DISCOVER, PIN, SESSION, COMPOSE, FILES, PEERS, DETAIL, PAGES };
struct row {
  Number id;
  int used, enabled, dir;
  char label[416], peer[65];
};
struct ui {
  W *window, *pages, *status, *head, *code, *submit, *bar, *chat, *offer,
      *entry, *counter;
  W *device[NEAR], *files[ROWS], *paired[ROWS], *detail, *accept, *reject,
      *send, *key[40];
  struct row nearby[32], books[ROWS], peers[ROWS];
  unsigned near_page, book_page, peer_page, books_n, peers_n;
  bool more_books, more_peers, connected, show_pin, editing, forget, closing,
      done, keyboard;
  enum page page;
  char network[4], pin[7], ticket[33], peer[65], alias[256], feedback[600];
  char *messages[HISTORY];
  size_t history, bytes, offset;
  bool has_older;
  Number chosen;
  long long expiry, closing_at, last_redraw;
  pid_t agent, lipc;
  long long lipc_at;
  bool close_pending;
  unsigned layout;
};
static struct gtk_api g;
static struct ui u;
static volatile sig_atomic_t ending, raising;
static long long now(void) {
  struct timespec t;
  clock_gettime(CLOCK_BOOTTIME, &t);
  return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}
static void signal_ui(int sig) {
  if (sig == SIGUSR1)
    raising = 1;
  else
    ending = 1;
}
static void setlabel(W *w, const char *text) {
  if (w)
    g.set(w, "label", text, NULL);
}
static void sensitive(W *w, bool active) {
  if (w)
    g.set(w, "sensitive", (int)active, NULL);
}
static void status(const char *fmt, ...) {
  va_list args;
  va_start(args, fmt);
  vsnprintf(u.feedback, sizeof(u.feedback), fmt, args);
  va_end(args);
  setlabel(u.status, u.feedback);
}
static bool command(const char *op, const char *fmt, ...) {
  char extra[LIMIT + 1];
  va_list args;
  va_start(args, fmt);
  int n = vsnprintf(extra, sizeof(extra), fmt, args);
  va_end(args);
  bool ok = !u.closing && n >= 0 && n <= LIMIT && post(op, extra);
  clear_private(extra, sizeof(extra));
  if (!ok)
    status("操作未发送，请重试或退出");
  return ok;
}
static void keyboard(bool open) {
  if (!u.window || open == u.keyboard)
    return;
  if (u.lipc > 0) {
    if (!open)
      u.close_pending = true;
    return;
  }
  pid_t pid = fork();
  if (pid == 0) {
    execl("/usr/bin/lipc-set-prop", "lipc-set-prop", "com.lab126.keyboard",
          open ? "open" : "close", "", (char *)NULL);
    _exit(127);
  }
  if (pid > 0) {
    u.lipc = pid;
    u.lipc_at = now();
    u.keyboard = open;
  } else
    status("请使用屏幕字母键盘");
}
static void keyboard_tick(void) {
  if (u.lipc <= 0)
    return;
  int status_code;
  if (waitpid(u.lipc, &status_code, WNOHANG) == 0) {
    if (now() - u.lipc_at > 2000)
      kill(u.lipc, SIGKILL);
    return;
  }
  u.lipc = 0;
  if (u.close_pending) {
    u.close_pending = false;
    keyboard(false);
  }
}
static void mask(void) {
  char label[64];
  snprintf(label, sizeof(label), "%s   %zu / 6",
           u.show_pin ? u.pin : &"******"[6 - strlen(u.pin)], strlen(u.pin));
  setlabel(u.code, label);
  sensitive(u.submit, strlen(u.pin) == 6);
  clear_private(label, sizeof(label));
}
static void wipe(void) {
  clear_private(u.pin, sizeof(u.pin));
  u.show_pin = false;
  u.expiry = 0;
  mask();
}
static void go(enum page page) {
  if (u.page == COMPOSE && page != COMPOSE)
    keyboard(false);
  if (page != PIN)
    wipe();
  u.page = page;
  if (u.window) {
    g.set(u.pages, "page", (int)page, NULL);
    g.gtk_widget_queue_draw_area(u.window, 0, 0, 4096, 4096);
  }
}
static void finish(void) {
  if (u.closing)
    return;
  keyboard(false);
  wipe();
  if (!post("shutdown", ""))
    shutdown(channel, SHUT_WR);
  u.closing = true;
  u.closing_at = now();
  status("正在停止传输并恢复网络…");
  sensitive(u.pages, false);
}
// Bound button requisitions without splitting a UTF-8 code point.
static void row_label(W *w, const char *s) {
  size_t i = 0;
  for (unsigned count = 0; s[i] && count < 32; count++) {
    i++;
    while (((unsigned char)s[i] & 192) == 128)
      i++;
  }
  char short_label[140];
  snprintf(short_label, sizeof(short_label), "%.*s%s", (int)i, s,
           s[i] ? "…" : "");
  setlabel(w, short_label);
}
static void render_near(void) {
  for (int i = 0; i < NEAR; i++) {
    struct row *r = &u.nearby[u.near_page * NEAR + i];
    row_label(u.device[i], r->used ? r->label : "—");
    sensitive(u.device[i], r->used && r->enabled);
  }
}
static void render_chat(void) {
  // Fill one e-ink page backwards, including the end of long, multiline
  // messages.
  char page[2048] = {0};
  size_t pos = sizeof(page) - 1, skip = u.offset * 14;
  unsigned line = 0, col = 0;
  u.has_older = false;
  for (size_t i = u.history; i; i--) {
    const char *start = u.messages[i - 1], *p = start + strlen(start);
    while (p > start) {
      const char *end = p;
      do {
        p--;
      } while (p > start && ((unsigned char)*p & 192) == 128);
      if (*p == '\n' || col == 24) {
        if (line++ >= skip && line < skip + 14)
          page[--pos] = '\n';
        col = 0;
      }
      if (line >= skip + 14) {
        u.has_older = true;
        goto draw;
      }
      if (*p != '\n') {
        if (line >= skip && (size_t)(end - p) < pos) {
          pos -= (size_t)(end - p);
          memcpy(page + pos, p, (size_t)(end - p));
        }
        col++;
      }
    }
    if (line++ >= skip && line < skip + 14)
      page[--pos] = '\n';
    col = 0;
    if (line >= skip + 14) {
      u.has_older = i > 1;
      break;
    }
  }
draw:
  if (u.chat)
    g.gtk_text_buffer_set_text(
        g.gtk_text_view_get_buffer((GtkTextView *)u.chat), page + pos, -1);
}
static void clear_chat(void) {
  while (u.history)
    free(u.messages[--u.history]);
  u.bytes = 0;
  u.offset = 0;
  render_chat();
}
static void message(const char *who, const char *text) {
  if (!*text || strlen(text) > 8192)
    return;
  char *line = NULL;
  int n = asprintf(&line, "%s   %s", who, text);
  if (n < 0)
    return;
  while (u.history && (u.history == HISTORY || u.bytes + (size_t)n > 131072)) {
    u.bytes -= strlen(u.messages[0]);
    free(u.messages[0]);
    u.history--;
    memmove(u.messages, u.messages + 1, u.history * sizeof(char *));
  }
  u.messages[u.history++] = line;
  u.bytes += (size_t)n;
  u.offset = 0;
  render_chat();
}
static void clear_offer(void) {
  memset(u.ticket, 0, sizeof(u.ticket));
  setlabel(u.offer, "收件位置  ·  documents/PeerDemo");
  sensitive(u.accept, false);
  sensitive(u.reject, false);
}
static void clear_rows(W **buttons) {
  for (int i = 0; i < ROWS; i++) {
    setlabel(buttons[i], "—");
    sensitive(buttons[i], false);
  }
}
static void incoming(const Packet *p) {
  const char *event = STR(p, "event"), *name = STR(p, "name");
  Number gen = number(p, "gen"), row = number(p, "row");
  if (gen < generation)
    return;
  if (gen > generation) {
    generation = gen;
    memset(u.nearby, 0, sizeof(u.nearby));
    u.near_page = 0;
    render_near();
  }
#define IS(s) (!strcmp(event, (s)))
  if (IS("closed")) {
    u.done = true;
    return;
  }
  if (u.closing || IS("ack"))
    return;
  if (IS("hello") || IS("idle")) {
    u.connected = false;
    clear_chat();
    clear_offer();
    memset(u.nearby, 0, sizeof(u.nearby));
    render_near();
    go(DISCOVER);
    setlabel(u.head, "近传   /   选择连接方式");
    if (IS("hello"))
      status("在两台设备选择相同的连接方式");
  } else if (IS("scanning")) {
    memset(u.nearby, 0, sizeof(u.nearby));
    u.near_page = 0;
    render_near();
    snprintf(u.network, sizeof(u.network), "%.3s", STR(p, "network"));
    go(DISCOVER);
    status("%s   ·   %s / %llu   ·   正在查找附近设备", u.network,
           STR(p, "address"), number(p, "prefix"));
  } else if (IS("candidate") || IS("candidate_lost")) {
    struct row *slot = NULL;
    for (int i = 0; i < 32; i++) {
      struct row *r = &u.nearby[i];
      if (r->used && r->id == row) {
        slot = r;
        break;
      }
      if (!slot && !r->used)
        slot = r;
    }
    if (slot) {
      slot->used = IS("candidate");
      slot->id = row;
      slot->enabled = YES(p, "enabled");
      snprintf(slot->label, sizeof(slot->label),
               "%.255s   ·   %.12s   %s     %s", *name ? name : "附近设备",
               STR(p, "platform"), STR(p, "mark"),
               YES(p, "paired") ? "可能已配对" : "首次连接");
      render_near();
    }
  } else if (IS("pin")) {
    wipe();
    u.expiry = now() + 1000 * (long long)((number(p, "seconds") > 60
                                               ? 60
                                               : number(p, "seconds")));
    go(PIN);
    status("输入对方显示的六位码");
  } else if (IS("stage")) {
    status("连接中   ·   %s", name);
  } else if (IS("session")) {
    u.connected = true;
    go(SESSION);
    clear_offer();
    char heading[480];
    snprintf(
        heading, sizeof(heading), "近传   /   %.255s   ·   %.4s   ·   %.8s",
        *name ? name : STR(p, "peer"), STR(p, "network"), STR(p, "carrier"));
    setlabel(u.head, heading);
    status("已验证，双方均可发送");
  } else if (IS("text"))
    message("对方", STR(p, "text"));
  else if (IS("text_sent")) {
    message("我", STR(p, "text"));
    status("文字已送达");
  } else if (IS("file_offer")) {
    const char *ticket = STR(p, "transfer");
    if (strlen(ticket) != 32 || strspn(ticket, "0123456789abcdef") != 32)
      return;
    memcpy(u.ticket, ticket, 33);
    char line[360];
    snprintf(line, sizeof(line), "收到   %.255s     %llu 字节", name,
             number(p, "size"));
    setlabel(u.offer, line);
    sensitive(u.accept, true);
    sensitive(u.reject, true);
    go(SESSION);
  } else if (IS("file_progress")) {
    Number total = number(p, "size"), bytes = number(p, "bytes");
    if (total && bytes <= total &&
        (now() - u.last_redraw >= 1000 || bytes == total)) {
      u.last_redraw = now();
      if (u.bar)
        g.gtk_progress_bar_set_fraction((GtkProgressBar *)u.bar,
                                        (double)bytes / (double)total);
      status("%llu / %llu 字节   ·   %llu%%", bytes, total,
             bytes * 100 / total);
    }
  } else if (IS("file_saved") || IS("file_sent")) {
    clear_offer();
    if (u.bar)
      g.gtk_progress_bar_set_fraction((GtkProgressBar *)u.bar, 1.0);
    status("%s   %s", IS("file_saved") ? "已保存至 PeerDemo" : "对方已保存",
           name);
  } else if (IS("files")) {
    u.books_n = 0;
    u.chosen = 0;
    u.book_page = (unsigned)number(p, "page");
    u.more_books = YES(p, "more");
    clear_rows(u.files);
    sensitive(u.send, false);
    go(FILES);
    status("电子书   /   %s     第 %u 页", name, u.book_page + 1);
  } else if (IS("file_row") && u.books_n < ROWS) {
    unsigned i = u.books_n++;
    struct row *r = &u.books[i];
    r->id = row;
    r->dir = YES(p, "directory");
    snprintf(r->label, sizeof(r->label), "%s   %.255s",
             r->dir ? "目录  ›" : "书籍", name);
    row_label(u.files[i], r->label);
    sensitive(u.files[i], true);
  } else if (IS("peers")) {
    u.peers_n = 0;
    u.peer_page = (unsigned)number(p, "page");
    u.more_peers = YES(p, "more");
    clear_rows(u.paired);
    go(PEERS);
    status("已配对设备   ·   第 %u 页", u.peer_page + 1);
  } else if (IS("peer") && u.peers_n < ROWS) {
    const char *peer = STR(p, "peer");
    if (strlen(peer) != 64 || strspn(peer, "0123456789abcdef") != 64)
      return;
    unsigned i = u.peers_n++;
    struct row *r = &u.peers[i];
    memcpy(r->peer, peer, 65);
    snprintf(r->label, sizeof(r->label), "%.255s   ·   %.12s   %s", name, peer,
             YES(p, "resume") ? "免码" : "需核对");
    row_label(u.paired[i], r->label);
    sensitive(u.paired[i], true);
  } else if (IS("file_error")) {
    clear_offer();
    if (u.bar)
      g.gtk_progress_bar_set_fraction((GtkProgressBar *)u.bar, 0.0);
    status("书籍传输未完成   ·   %s", STR(p, "message"));
  } else if (IS("error")) {
    status("操作未完成   ·   %s", STR(p, "message"));
    if (u.page == PIN) {
      wipe();
      go(DISCOVER);
    }
  }
#undef IS
}
static gboolean packet_ready(GIOChannel *io, int flags, void *ctx) {
  (void)io;
  (void)ctx;
  for (unsigned i = 0; i < 32; i++) {
    Packet packet;
    int r = receive_packet(&packet);
    if (r == 1) {
      incoming(&packet);
      continue;
    }
    if (r < 0 || (flags & (G_IO_ERR | G_IO_HUP | G_IO_NVAL))) {
      u.done = true;
      if (u.window)
        g.gtk_main_quit();
      return 0;
    }
    break;
  }
  return 1;
}

enum action {
  EXIT = 1,
  LAN,
  P2P,
  REFRESH,
  NEAR_NEXT,
  PAIR_LIST,
  STOP,
  REVEAL,
  CLEAR,
  DEL,
  SUBMIT,
  COMPOSING,
  PICK,
  ACCEPT,
  REJECT,
  CANCEL,
  DISCONNECT,
  OLDER,
  NEWER,
  BACK,
  PREVIOUS,
  NEXT,
  UP,
  SEND,
  FORGET,
  RENAME,
  RETURN_PEERS,
  EDIT_DONE,
  EDIT_BACK,
  SYSTEM,
  SHIFT,
  SYMBOLS,
  SPACE,
  LINE,
  ERASE,
  DIGIT = 100,
  NEAR_ROW = 120,
  BOOK_ROW = 140,
  PEER_ROW = 160,
  CHARACTER = 180
};
static const char keys[][41] = {"1234567890qwertyuiopasdfghjkl;zxcvbnm,./",
                                "1234567890QWERTYUIOPASDFGHJKL:ZXCVBNM!?-",
                                "!@#$%^&*()_+-=[]{}\\|;:'\",.<>/?"};

static void relabel_keys(void) {
  for (int i = 0; i < 40; i++) {
    char s[2] = {keys[u.layout][i], 0};
    setlabel(u.key[i], s);
    sensitive(u.key[i], *s != 0);
  }
}
static void edit_insert(const char *s) {
  GtkEditable *entry = (GtkEditable *)u.entry;
  int a = 0, b = 0;
  if (g.gtk_editable_get_selection_bounds(entry, &a, &b))
    g.gtk_editable_delete_text(entry, a, b);
  int pos = g.gtk_editable_get_position(entry);
  if (s) {
    g.gtk_editable_insert_text(entry, s, -1, &pos);
    g.gtk_editable_set_position(entry, pos);
  } else if (pos > 0 && a == b)
    g.gtk_editable_delete_text(entry, pos - 1, pos);
}
static void text_count(W *widget, void *data) {
  (void)data;
  const char *text = g.text((GtkEntry *)widget);
  char counter[64];
  snprintf(counter, sizeof(counter), "%zu / %d UTF-8 字节", strlen(text),
           u.editing ? 80 : 8192);
  setlabel(u.counter, counter);
}
static void compose(bool editing) {
  u.editing = editing;
  g.gtk_entry_set_max_length((GtkEntry *)u.entry, editing ? 80 : 8192);
  g.gtk_entry_set_text((GtkEntry *)u.entry, "");
  text_count(u.entry, NULL);
  status("%s", editing ? "输入本地别名" : "写文字   ·   可切换系统键盘");
  go(COMPOSE);
  g.focus(u.entry);
}
static void submit_text(void) {
  const char *s = g.text((GtkEntry *)u.entry);
  char escaped[LIMIT + 1];
  if (!*s || strlen(s) > (u.editing ? 80 : 8192) ||
      !escape(s, escaped, sizeof(escaped))) {
    status("内容为空或过长");
    return;
  }
  if (u.editing) {
    if (command("rename", ",\"peer\":\"%s\",\"name\":\"%s\"", u.peer,
                escaped)) {
      go(PEERS);
      command("paired", ",\"page\":%u", u.peer_page);
    }
  } else if (command("text", ",\"text\":\"%s\"", escaped)) {
    g.gtk_entry_set_text((GtkEntry *)u.entry, "");
    go(SESSION);
    status("已提交文字");
  }
  clear_private(escaped, sizeof(escaped));
}
static void action(W *button, void *data) {
  (void)button;
  int a = (int)(intptr_t)data;
  if (u.closing)
    return;
  if (a >= DIGIT && a < DIGIT + 10) {
    size_t n = strlen(u.pin);
    if (u.page == PIN && u.expiry > now() && n < 6) {
      u.pin[n] = (char)('0' + a - DIGIT);
      mask();
    }
  } else if (a >= NEAR_ROW && a < NEAR_ROW + NEAR) {
    struct row *r = &u.nearby[NEAR * u.near_page + a - NEAR_ROW];
    if (r->used && r->enabled)
      command("select", ",\"row\":%llu", r->id);
  } else if (a >= BOOK_ROW && (unsigned)(a - BOOK_ROW) < u.books_n) {
    struct row *r = &u.books[a - BOOK_ROW];
    if (r->dir)
      command("open_dir", ",\"row\":%llu", r->id);
    else {
      u.chosen = r->id;
      status("准备发送   %s", r->label);
      sensitive(u.send, true);
    }
  } else if (a >= PEER_ROW && (unsigned)(a - PEER_ROW) < u.peers_n) {
    struct row *r = &u.peers[a - PEER_ROW];
    memcpy(u.peer, r->peer, 65);
    u.forget = false;
    char line[560];
    snprintf(line, sizeof(line), "%.415s\n\n%.32s\n%.32s", r->label, u.peer,
             u.peer + 32);
    setlabel(u.detail, line);
    go(DETAIL);
    status("请核对完整设备 ID");
  } else if (a >= CHARACTER && a < CHARACTER + 40) {
    char key[2] = {keys[u.layout][a - CHARACTER], 0};
    edit_insert(key);
  } else
    switch (a) {
    case EXIT:
      finish();
      break;
    case LAN:
    case P2P:
    case REFRESH:
      if (a != REFRESH)
        snprintf(u.network, 4, "%s", a == LAN ? "lan" : "p2p");
      if (*u.network)
        command("discover", ",\"network\":\"%s\"", u.network);
      else
        status("请先选择 LAN 或 P2P");
      break;
    case NEAR_NEXT: {
      unsigned last = 0;
      for (int i = 0; i < 32; i++)
        if (u.nearby[i].used)
          last = (unsigned)i / NEAR;
      u.near_page = (u.near_page + 1) % (last + 1);
      render_near();
      status("附近设备   ·   第 %u 页", u.near_page + 1);
      break;
    }
    case PAIR_LIST:
      command("paired", ",\"page\":0");
      break;
    case STOP:
      command("cancel", "");
      go(DISCOVER);
      break;
    case REVEAL:
      u.show_pin = !u.show_pin;
      mask();
      break;
    case CLEAR:
      clear_private(u.pin, sizeof(u.pin));
      mask();
      break;
    case DEL:
      if (*u.pin)
        u.pin[strlen(u.pin) - 1] = 0;
      mask();
      break;
    case SUBMIT:
      if (u.expiry > now() && strlen(u.pin) == 6 &&
          command("pin", ",\"code\":\"%s\"", u.pin)) {
        wipe();
        status("正在验证…");
        go(DISCOVER);
      }
      break;
    case COMPOSING:
      compose(false);
      break;
    case PICK:
      command("browse", ",\"page\":0");
      break;
    case REJECT:
    case ACCEPT:
      if (*u.ticket && command(a == ACCEPT ? "accept" : "reject",
                               ",\"transfer\":\"%s\"", u.ticket))
        clear_offer();
      break;
    case CANCEL:
      command("cancel", "");
      clear_offer();
      break;
    case DISCONNECT:
      command("disconnect", "");
      status("正在断开…");
      break;
    case OLDER:
      if (u.has_older)
        u.offset++;
      render_chat();
      break;
    case NEWER:
      if (u.offset)
        u.offset--;
      render_chat();
      break;
    case BACK:
      go(u.connected ? SESSION : DISCOVER);
      break;
    case NEXT:
    case PREVIOUS: {
      bool files = u.page == FILES;
      unsigned page = files ? u.book_page : u.peer_page;
      if (a == NEXT && (files ? u.more_books : u.more_peers))
        page++;
      else if (a == PREVIOUS && page)
        page--;
      else
        break;
      command(files ? "browse" : "paired", ",\"page\":%u", page);
      break;
    }
    case UP:
      command("up", "");
      break;
    case SEND:
      if (u.chosen && command("send_book", ",\"row\":%llu", u.chosen)) {
        go(SESSION);
        status("正在检查书籍…");
      }
      break;
    case RETURN_PEERS:
      go(PEERS);
      break;
    case FORGET:
      if (!u.forget) {
        u.forget = true;
        status("再次点击忘记以确认，已收书籍将保留");
      } else if (command("forget", ",\"peer\":\"%s\"", u.peer)) {
        go(PEERS);
        command("paired", ",\"page\":0");
      }
      break;
    case RENAME:
      compose(true);
      break;
    case EDIT_DONE:
      submit_text();
      break;
    case EDIT_BACK:
      go(u.editing ? DETAIL : SESSION);
      break;
    case SYSTEM:
      g.focus(u.entry);
      keyboard(!u.keyboard);
      break;
    case SHIFT:
      u.layout = u.layout == 1 ? 0 : 1;
      relabel_keys();
      break;
    case SYMBOLS:
      u.layout = u.layout == 2 ? 0 : 2;
      relabel_keys();
      break;
    case SPACE:
      edit_insert(" ");
      break;
    case LINE:
      edit_insert("\n");
      break;
    case ERASE:
      edit_insert(NULL);
      break;
    default:
      break;
    }
}
#define CLICK(a) action(NULL, (void *)(intptr_t)(a))
static gboolean close_window(W *w, void *event, void *data) {
  (void)w;
  (void)event;
  (void)data;
  finish();
  return 1;
}
static void unmap(W *w, void *data) {
  (void)w;
  (void)data;
  if (u.page == PIN)
    wipe();
  if (!u.keyboard)
    finish();
}
static gboolean tick(void *ctx) {
  (void)ctx;
  keyboard_tick();
  if (ending)
    finish();
  if (raising && !u.closing) {
    raising = 0;
    g.present((GtkWindow *)u.window);
  }
  if (u.expiry && now() >= u.expiry) {
    CLICK(STOP);
    status("验证码已超时");
  }
  if (u.done || (u.closing && now() - u.closing_at > 15000)) {
    if (u.window)
      g.gtk_main_quit();
    return 0;
  }
  return 1;
}
static void pack(W *box, W *child, int fill) {
  g.gtk_box_pack_start((GtkBox *)box, child, fill, 1, 5);
}
static W *grid(W *parent, int rows, int cols, int expand) {
  W *t = g.gtk_table_new(rows, cols, 1);
  pack(parent, t, expand);
  return t;
}
static W *button(W *t, int row, int col, const char *name, int a) {
  W *b = g.gtk_button_new_with_label(name);
  g.set(b, "height-request", 104, "can-focus", 0, NULL);
  g.gtk_table_attach_defaults((GtkTable *)t, b, col, col + 1, row, row + 1);
  g.g_signal_connect_data(b, "clicked", (GCallback)action, (void *)(intptr_t)a,
                          NULL, 0);
  return b;
}
static W *page(void) {
  W *v = g.gtk_vbox_new(0, 12);
  g.gtk_notebook_append_page((GtkNotebook *)u.pages, v, NULL);
  return v;
}
static W *label(W *box, const char *text, int fill) {
  W *w = g.gtk_label_new(text);
  g.set(w, "wrap", 1, "selectable", 0, NULL);
  pack(box, w, fill);
  return w;
}
static void screen(void) {
  W *window = u.window = g.gtk_window_new(GTK_WINDOW_TOPLEVEL);
  g.gtk_window_set_title((GtkWindow *)window, TITLE);
  g.gtk_window_set_default_size((GtkWindow *)window, UI_WIDTH, UI_HEIGHT);
  g.gtk_container_set_border_width((GtkContainer *)window, 28);
  g.g_signal_connect_data(window, "delete-event", (GCallback)close_window, NULL,
                          NULL, 0);
  g.g_signal_connect_data(window, "unmap", (GCallback)unmap, NULL, NULL, 0);
  W *v = g.gtk_vbox_new(0, 12);
  g.gtk_container_add((GtkContainer *)window, v);
  u.head = label(v, "近传   /   启动中", 0);
  u.status = label(v, "正在连接本机服务…", 0);
  u.pages = g.gtk_notebook_new();
  g.set(u.pages, "show-tabs", 0, "show-border", 0, NULL);
  pack(v, u.pages, 1);
  W *p = page(), *t = grid(p, 1, 2, 0);
  button(t, 0, 0, "局域网  LAN", LAN);
  button(t, 0, 1, "直连  P2P", P2P);
  label(p, "附近设备    /    点击一行连接", 0);
  t = grid(p, NEAR, 1, 1);
  for (int i = 0; i < NEAR; i++)
    u.device[i] = button(t, i, 0, "—", NEAR_ROW + i);
  t = grid(p, 1, 4, 0);
  button(t, 0, 0, "刷新", REFRESH);
  button(t, 0, 1, "下一页", NEAR_NEXT);
  button(t, 0, 2, "已配对", PAIR_LIST);
  button(t, 0, 3, "停止", STOP);
  p = page();
  u.code = label(p, "", 0);
  t = grid(p, 4, 3, 1);
  for (int i = 0; i < 9; i++) {
    char digit[] = {(char)('1' + i), 0};
    button(t, i / 3, i % 3, digit, DIGIT + i + 1);
  }
  button(t, 3, 0, "清空", CLEAR);
  button(t, 3, 1, "0", DIGIT);
  button(t, 3, 2, "退格", DEL);
  t = grid(p, 1, 3, 0);
  button(t, 0, 0, "返回", STOP);
  button(t, 0, 1, "查看 / 隐藏", REVEAL);
  u.submit = button(t, 0, 2, "确认", SUBMIT);
  p = page();
  u.chat = g.gtk_text_view_new();
  g.set(u.chat, "editable", 0, "cursor-visible", 0, "wrap-mode", 3, NULL);
  pack(p, u.chat, 1);
  t = grid(p, 1, 4, 0);
  button(t, 0, 0, "较早", OLDER);
  button(t, 0, 1, "较新", NEWER);
  button(t, 0, 2, "写文字", COMPOSING);
  button(t, 0, 3, "选电子书", PICK);
  u.offer = label(p, "", 0);
  u.bar = g.gtk_progress_bar_new();
  pack(p, u.bar, 0);
  t = grid(p, 1, 4, 0);
  u.reject = button(t, 0, 0, "拒绝", REJECT);
  u.accept = button(t, 0, 1, "接收", ACCEPT);
  button(t, 0, 2, "取消传输", CANCEL);
  button(t, 0, 3, "断开", DISCONNECT);
  p = page();
  u.entry = g.gtk_entry_new();
  g.set(u.entry, "height-request", 125, "truncate-multiline", 0, NULL);
  pack(p, u.entry, 0);
  u.counter = label(p, "", 0);
  g.g_signal_connect_data(u.entry, "changed", (GCallback)text_count, NULL, NULL,
                          0);
  t = grid(p, 1, 3, 0);
  button(t, 0, 0, "返回", EDIT_BACK);
  button(t, 0, 1, "系统键盘", SYSTEM);
  button(t, 0, 2, "发送 / 保存", EDIT_DONE);
  t = grid(p, 4, 10, 1);
  for (int i = 0; i < 40; i++)
    u.key[i] = button(t, i / 10, i % 10, "", CHARACTER + i);
  relabel_keys();
  t = grid(p, 1, 5, 0);
  button(t, 0, 0, "Aa", SHIFT);
  button(t, 0, 1, "符号", SYMBOLS);
  button(t, 0, 2, "空格", SPACE);
  button(t, 0, 3, "换行", LINE);
  button(t, 0, 4, "退格", ERASE);
  p = page();
  t = grid(p, ROWS, 1, 1);
  for (int i = 0; i < ROWS; i++)
    u.files[i] = button(t, i, 0, "—", BOOK_ROW + i);
  t = grid(p, 1, 5, 0);
  button(t, 0, 0, "返回", BACK);
  button(t, 0, 1, "上级", UP);
  button(t, 0, 2, "上页", PREVIOUS);
  button(t, 0, 3, "下页", NEXT);
  u.send = button(t, 0, 4, "发送", SEND);
  p = page();
  t = grid(p, ROWS, 1, 1);
  for (int i = 0; i < ROWS; i++)
    u.paired[i] = button(t, i, 0, "—", PEER_ROW + i);
  t = grid(p, 1, 3, 0);
  button(t, 0, 0, "返回", BACK);
  button(t, 0, 1, "上页", PREVIOUS);
  button(t, 0, 2, "下页", NEXT);
  p = page();
  u.detail = label(p, "", 1);
  t = grid(p, 1, 3, 0);
  button(t, 0, 0, "返回", RETURN_PEERS);
  button(t, 0, 1, "改名", RENAME);
  button(t, 0, 2, "忘记", FORGET);
  button(grid(v, 1, 1, 0), 0, 0, "退出近传", EXIT);
  clear_offer();
  render_near();
  g.gtk_widget_show_all(window);
  go(DISCOVER);
}

static bool start_agent(void) {
  int ends[2];
  if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, ends))
    return false;
  pid_t child = fork();
  if (child < 0) {
    close(ends[0]);
    close(ends[1]);
    return false;
  }
  if (!child) {
    close(ends[0]);
    if (dup2(ends[1], 3) < 0 || fcntl(3, F_SETFD, 0) < 0)
      _exit(126);
    long max = sysconf(_SC_OPEN_MAX);
    for (int fd = 4; fd < (max > 0 ? max : 65536); fd++)
      close(fd);
    execl(AGENT, "peer-demo-kindle", "3", (char *)NULL);
    _exit(127);
  }
  close(ends[1]);
  u.agent = child;
  channel = ends[0];
  return fcntl(channel, F_SETFL, O_NONBLOCK) == 0 && post("hello", "");
}
static bool stop_agent(void) {
  if (channel >= 0)
    close(channel);
  if (u.agent <= 0)
    return false;
  int status_code = 0;
  for (int i = 0; i < 200; i++) {
    pid_t p = waitpid(u.agent, &status_code, WNOHANG);
    if (p == u.agent)
      return WIFEXITED(status_code) && WEXITSTATUS(status_code) == 0;
    if (p < 0 && errno != EINTR)
      return false;
    if (i == 40)
      kill(u.agent, SIGTERM);
    usleep(50000);
  }
  // Only our unreaped child can own this PID.
  kill(u.agent, SIGKILL);
  waitpid(u.agent, NULL, 0);
  return false;
}
int main(int argc, char **argv) {
  signal(SIGTERM, signal_ui);
  signal(SIGINT, signal_ui);
  signal(SIGHUP, signal_ui);
  signal(SIGUSR1, signal_ui);
  signal(SIGPIPE, SIG_IGN);
  void *glib = load_library("libglib-2.0.so.0");
  void *object = load_library("libgobject-2.0.so.0");
  void *gdk = load_library("libgdk-x11-2.0.so.0");
  void *gtk = load_library("libgtk-x11-2.0.so.0");
  if (!resolve_api(&g, glib, object, gdk, gtk) ||
      !g.gtk_init_check(&argc, &argv))
    return 2;
  if (!start_agent()) {
    stop_agent();
    return 3;
  }
  GIOChannel *io = g.g_io_channel_unix_new(channel);
  if (!io) {
    stop_agent();
    return 4;
  }
  g.g_io_add_watch(io, G_IO_IN | G_IO_HUP | G_IO_ERR | G_IO_NVAL, packet_ready,
                   NULL);
  g.g_timeout_add(200, tick, NULL);
  screen();
  g.gtk_main();
  u.closing = true;
  keyboard(false);
  while (u.lipc > 0) {
    keyboard_tick();
    usleep(10000);
  }
  wipe();
  clear_chat();
  g.g_io_channel_unref(io);
  g.gtk_widget_destroy(u.window);
  return stop_agent() && u.done ? 0 : 5;
}
