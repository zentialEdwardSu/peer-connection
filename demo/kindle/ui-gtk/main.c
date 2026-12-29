#define _GNU_SOURCE
#include "gtk_abi.h"
#include "packet.h"
#include <fcntl.h>
#include <math.h>
#include <signal.h>
#include <stdarg.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>

#define TITLE "L:A_N:application_ID:io.peerconnection.transferdemo_PC:T"
#define ROWS 12
#define NEAR 4
#define NEAR_CAPACITY 96
#define DISCOVERY_NOTE "仅可发现设备，请连接 WLAN 后刷新以传输"
#define RECENT 3
#define HISTORY_ROWS 8
typedef GtkWidget W;
enum page {
  DISCOVER,
  PIN,
  SESSION,
  COMPOSE,
  FILES,
  PEERS,
  DETAIL,
  HISTORY,
  HISTORY_DETAIL,
  EXPORT_CONFIRM,
  PAGES
};
struct row {
  Number id;
  int used, enabled, dir, automatic, incoming;
  char outcome[40];
  char label[520], peer[65], marker[24], route[80];
};
enum section { TRANSFERS, PAIRED, LOG, SECTIONS };
struct recent_list {
  W *rows[RECENT], *empty, *more;
};
struct ui {
  W *sidebar, *tabs[SECTIONS], *rail_state, *warn_wrap, *pin_entry,
      *peer_connect, *near_next, *near_prev;
  W *forget_button, *add_peer, *refresh, *stop_connect;
  unsigned online_count, percent;
  W *overlay_button;
  bool overlay_enabled, overlay_ready;
  struct recent_list recent_view[2];
  struct row recent[RECENT];
  unsigned recent_n;
  bool scanning, discovery_only, connecting, display_pin, from_recent, recent_ok;
  char connected_id[65];
  Number free_bytes, capacity;
  long long scan_begin;
  enum section tab;

  W *window, *pages, *status, *head, *code, *submit, *bar, *offer, *peer_label,
      *near_primary, *near_export, *entry, *counter;
  W *nav_back, *session_list, *session_dialog, *dialog_title;
  W *dismiss_share, *dialog_buttons, *warning_title, *warning_doc,
      *target_action;
  W *empty_peers, *empty_history, *empty_files;
  W *warn_prev, *warn_next, *warn_nav;
  unsigned warn_page, warn_total;
  char warnings[8][224];
  W *history_previous, *history_next, *history_clear, *switch_device;
  W *file_previous, *file_next, *peer_previous, *peer_next;
  W *device[NEAR], *files[ROWS], *paired[ROWS], *detail, *accept, *reject,
      *send, *key[40], *history_rows[HISTORY_ROWS], *history_detail, *primary,
      *summary, *auto_button, *export_warning, *cancel_transfer,
      *receive_controls, *export_title;
  struct row nearby[NEAR_CAPACITY], books[ROWS], peers[ROWS];
  unsigned near_page, book_page, peer_page, books_n, peers_n;
  bool auto_checked;
  bool active_transfer, more_books, more_peers, connected, show_pin, editing,
      forget, closing, done, keyboard;
  enum page page;
  char pin[7], ticket[33], peer[65], alias[256], feedback[600];
  struct row history_data[HISTORY_ROWS];
  unsigned history_page, history_n;
  bool more_history, scan_started, exporting, export_pending, export_book,
      clear_history_pending;
  char export_name[256], connected_name[256];
  Number export_pages;
  double touch_x, touch_y;
  long long touch_at;
  Number chosen;
  long long expiry, closing_at, last_redraw;
  pid_t lipc;
  long long lipc_at;
  bool close_pending;
  unsigned layout;
};
static struct gtk_api g;
struct cairo_api {
  void (*destroy)(cairo_t *);
  void (*set_source_rgb)(cairo_t *, double, double, double);
  void (*set_line_width)(cairo_t *, double);
  void (*move_to)(cairo_t *, double, double);
  void (*line_to)(cairo_t *, double, double);
  void (*curve_to)(cairo_t *, double, double, double, double, double, double);
  void (*stroke)(cairo_t *);
  void (*fill)(cairo_t *);
  void *(*layout)(W *, const char *);
  void (*measure)(void *, int *, int *);
  void (*show_layout)(cairo_t *, void *);
  void (*unref)(void *);
  int (*has_window)(W *);
  int (*state)(W *);
  W *(*hbox)(int, int);
  W *(*child)(W *);
  W *(*align)(float, float, float, float);
  W *(*event_box)(void);
  void (*arc)(cairo_t *, double, double, double, double, double);
  void (*set_width)(void *, int);
  void (*ellipsize)(void *, int);
  void (*translate)(cairo_t *, double, double);
  int (*screen_width)(void), (*screen_height)(void);
};
static struct cairo_api c;
static bool load_cairo(void) {
  void *library = load_library("libcairo.so.2");
  bool ok = true;
#define CAIRO(name) ok = load_symbol(library, "cairo_" #name, &c.name) && ok
  CAIRO(destroy);
  CAIRO(set_source_rgb);
  CAIRO(set_line_width);
  CAIRO(move_to);
  CAIRO(line_to);
  CAIRO(curve_to);
  CAIRO(stroke);
  CAIRO(fill);
  void *gtk = load_library("libgtk-x11-2.0.so.0");
  ok = load_symbol(gtk, "gtk_widget_create_pango_layout", &c.layout) && ok;
  ok = load_symbol(gtk, "pango_layout_get_pixel_size", &c.measure) && ok;
  ok = load_symbol(gtk, "pango_cairo_show_layout", &c.show_layout) && ok;
  ok = load_symbol(gtk, "g_object_unref", &c.unref) && ok;
  ok = load_symbol(gtk, "gtk_widget_get_has_window", &c.has_window) && ok;
  ok = load_symbol(gtk, "gtk_widget_get_state", &c.state) && ok;
  ok = load_symbol(gtk, "gtk_hbox_new", &c.hbox) && ok;
  ok = load_symbol(gtk, "gtk_bin_get_child", &c.child) && ok;
  CAIRO(arc);
  ok = load_symbol(gtk, "gtk_alignment_new", &c.align) && ok;
  ok = load_symbol(gtk, "gtk_event_box_new", &c.event_box) && ok;
  ok = load_symbol(gtk, "pango_layout_set_width", &c.set_width) && ok;
  ok = load_symbol(gtk, "pango_layout_set_ellipsize", &c.ellipsize) && ok;
  CAIRO(translate);
  ok = load_symbol(gtk, "gdk_screen_width", &c.screen_width) && ok;
  ok = load_symbol(gtk, "gdk_screen_height", &c.screen_height) && ok;
#undef CAIRO
  return ok;
}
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
static void show(W *widget, bool visible);
static void status(const char *fmt, ...) {
  va_list args;
  va_start(args, fmt);
  vsnprintf(u.feedback, sizeof(u.feedback), fmt, args);
  va_end(args);
  setlabel(u.status, u.feedback);
  show(u.status, *u.feedback != 0);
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
  snprintf(label, sizeof(label), "%s",
           u.show_pin ? u.pin : &"******"[6 - strlen(u.pin)]);
  setlabel(u.code, label);
  sensitive(u.submit, strlen(u.pin) == 6);
  clear_private(label, sizeof(label));
}
static void wipe(void) {
  clear_private(u.pin, sizeof(u.pin));
  u.show_pin = false;
  u.display_pin = false;
  u.expiry = 0;
  mask();
}
static const char *const title[PAGES] = {
    "Mercury",    "配对设备", "Mercury",  "设备名称", "选择文件",
    "已配对设备", "设备选项", "传输历史", "传输详情", "Mercury"};
static void redraw(W *w) {
  if (w)
    g.gtk_widget_queue_draw_area(w, 0, 0, 2480, 2480);
}
static bool dialog_open(void) {
  return u.page == EXPORT_CONFIRM ||
         (u.page == SESSION &&
          (u.active_transfer || *u.ticket || u.export_pending));
}
static void navigation(void) {
  bool root = u.page == DISCOVER || u.page == SESSION || u.page == PEERS ||
              u.page == HISTORY;
  bool full = u.page == PIN || u.page == COMPOSE || dialog_open();
  enum section section =
      u.page == PEERS || u.page == DETAIL || u.page == COMPOSE ? PAIRED
      : u.page == HISTORY || (u.page == HISTORY_DETAIL && !u.from_recent)
          ? LOG
          : TRANSFERS;
  if (u.tab != section) {
    W *previous = u.tabs[u.tab];
    u.tab = section;
    redraw(previous);
    redraw(u.tabs[u.tab]);
  }
  show(u.warn_wrap, u.page == EXPORT_CONFIRM);
  show(u.session_dialog, u.page == SESSION && dialog_open());
  show(u.sidebar, !full);
  show(u.nav_back, !root && u.page != EXPORT_CONFIRM);
  setlabel(u.head, root ? "Mercury" : title[u.page]);
}
static struct row *online_row(const char *peer) {
  if (!u.scanning || !*peer)
    return NULL;
  for (unsigned i = 0; i < NEAR_CAPACITY; i++) {
    struct row *r = &u.nearby[i];
    if (r->used && r->enabled && r->automatic && !strcmp(peer, r->peer))
      return r;
  }
  return NULL;
}
static const char *presence(const char *peer) {
  if (u.connected && !strcmp(peer, u.connected_id))
    return "已连接";
  struct row *online = online_row(peer);
  if (online)
    return online->incoming ? "请求连接" : "在线";
  return !u.scanning ? "未查找" : u.scan_begin ? "查找中" : "离线";
}
// Each paired identity is counted once, including while discovery hints merge.
static unsigned count_online(void) {
  unsigned n = 0;
  for (unsigned i = 0; i < NEAR_CAPACITY; i++) {
    struct row *r = &u.nearby[i];
    if (r->used && online_row(r->peer) == r)
      n++;
  }
  return n;
}
static void update_presence(void) {
  show(u.add_peer, !u.connected && !u.connecting);
  unsigned online = count_online();
  if (u.online_count != online) {
    u.online_count = online;
    redraw(u.rail_state);
  }
  if (u.page == PEERS)
    for (unsigned i = 0; i < u.peers_n; i++)
      redraw(u.paired[i]);
  if (u.page == DETAIL) {
    show(u.peer_connect, online_row(u.peer) != NULL);
    sensitive(u.forget_button, !u.connected);
  }
}
static void update_rail(void) {
  redraw(u.rail_state);
  update_presence();
}

static void go(enum page page) {
  if (u.page == COMPOSE && page != COMPOSE)
    keyboard(false);
  if (page != PIN)
    wipe();
  bool changed = u.page != page;
  u.page = page;
  navigation();
  update_presence();
  if (u.window && changed)
    g.set(u.pages, "page", (int)page, NULL);
}
static void finish(void) {
  if (u.closing)
    return;
  keyboard(false);
  wipe();
  u.closing = true;
  u.closing_at = now();
  u.done = true;
  if (u.window)
    g.gtk_main_quit();
}
// Let Pango keep the start and end, including the extension or peer marker.
static void row_label(W *w, const char *s) {
  setlabel(w, s);
  if (w) {
    W *child = c.child(w);
    if (child)
      g.set(child, "ellipsize", 2, "max-width-chars", 32, NULL);
  }
}
static void show(W *widget, bool visible);
static void render_near(void) {
  for (int i = 0; i < NEAR; i++) {
    struct row *r = &u.nearby[u.near_page * NEAR + i];
    char caption[480] = "";
    if (r->used) {
      bool conflict = false;
      for (int j = 0; j < NEAR_CAPACITY; j++)
        if (&u.nearby[j] != r && u.nearby[j].used &&
            !strcmp(u.nearby[j].label, r->label))
          conflict = true;
      snprintf(caption, sizeof caption, "%.255s%s%s%s%s", r->label,
               conflict ? "  " : "", conflict ? r->marker : "",
               *r->route ? " · " : "", r->route);
    }
    row_label(u.device[i], caption);
    show(u.device[i], r->used);
    if (r->used)
      redraw(u.device[i]);
    sensitive(u.device[i], u.scanning && r->used && r->enabled);
  }
  show(u.refresh, !u.connecting);
  show(u.stop_connect, u.connecting);
  bool current = false;
  for (int i = 0; i < NEAR; i++)
    current |= u.nearby[u.near_page * NEAR + i].used;
  if (!current && u.near_page) {
    u.near_page--;
    render_near();
    return;
  }
  bool has = false;
  for (int i = 0; i < NEAR_CAPACITY; i++)
    has |= u.nearby[i].used;
  show(u.near_primary, !has);
  bool more = false;
  for (unsigned i = (u.near_page + 1) * NEAR; i < NEAR_CAPACITY; i++)
    more |= u.nearby[i].used;
  show(u.near_next, more);
  show(u.near_prev, u.near_page != 0);
  update_presence();
  if (has && u.page == DISCOVER && !strcmp(u.feedback, "正在查找设备…"))
    status("%s", "");
}
static void show(W *widget, bool visible) {
  if (widget) {
    if (visible)
      g.gtk_widget_show(widget);
    else
      g.gtk_widget_hide(widget);
  }
}
static void transfer_controls(void) {
  bool offer = *u.ticket != 0;
  bool sharing =
      u.export_pending && !offer && (!u.active_transfer || u.exporting);
  bool dialog = sharing || offer || u.active_transfer;
  show(u.session_list, !dialog);
  show(u.session_dialog, dialog);
  show(u.dialog_buttons, sharing && !u.active_transfer);
  show(u.target_action, sharing && !u.active_transfer);
  show(u.peer_label, offer || u.active_transfer);
  show(u.dismiss_share, sharing && !u.active_transfer && !u.export_book);
  show(u.export_title, sharing);
  show(u.offer, offer || (u.active_transfer && !sharing));
  setlabel(u.dialog_title, offer               ? "接收文件"
                           : u.active_transfer ? "文件传输"
                                               : "分享");
  show(u.receive_controls, offer);
  show(u.primary, sharing && !u.active_transfer);
  show(u.summary,
       u.export_pending && u.export_book && !u.active_transfer && !*u.ticket);
  show(u.switch_device, !u.active_transfer && !*u.ticket);
  show(u.cancel_transfer, u.active_transfer);
  if (!u.active_transfer || u.exporting) {
    u.last_redraw = 0;
    u.percent = 0;
  }
  show(u.bar, u.active_transfer && u.last_redraw);
  navigation();
}
static void clear_offer(void) {
  memset(u.ticket, 0, sizeof(u.ticket));
  setlabel(u.offer, "");
  sensitive(u.accept, false);
  sensitive(u.reject, false);
  transfer_controls();
}
static void clear_rows(W **buttons) {
  for (int i = 0; i < ROWS; i++) {
    setlabel(buttons[i], "");
    sensitive(buttons[i], false);
    show(buttons[i], false);
  }
}
static void clear_export_title(void) {
  setlabel(u.export_title, "");
  setlabel(u.near_export, "");
  show(u.near_export, false);
}
static const char *result_label(const char *result) {
  if (!strcmp(result, "sent"))
    return "已发送";
  if (!strcmp(result, "saved"))
    return "已保存";
  if (!strcmp(result, "failed"))
    return "失败";
  if (!strcmp(result, "rejected"))
    return "已拒绝";
  if (!strcmp(result, "cancelled"))
    return "已取消";
  if (!strcmp(result, "outcome_unknown"))
    return "待核实";
  return "未完成";
}
static const char *error_label(const char *message) {
  // Localized service errors contain actionable, source-specific information.
  if ((unsigned char)*message >= 0x80)
    return message;
  if (!strcmp(message, "busy"))
    return "正在处理另一项任务";
  if (!strcmp(message, "too_large"))
    return "文件超过 1 GiB";
  if (!strcmp(message, "unsupported_file_type") ||
      !strcmp(message, "unsupported"))
    return "文件格式不支持";
  if (!strcmp(message, "cancelled"))
    return "已取消";
  if (!strcmp(message, "rejected"))
    return "对方已拒绝";
  if (!strcmp(message, "expired") || !strcmp(message, "timeout"))
    return "操作超时";
  if (!strcmp(message, "length") || !strcmp(message, "hash") ||
      !strcmp(message, "mismatch"))
    return "文件校验失败";
  if (!strcmp(message, "space") || !strcmp(message, "no_space"))
    return "存储空间不足";
  if (!strcmp(message, "outcome_unknown"))
    return "保存结果待核实";
  if (!strcmp(message, "saved_with_teardown_error"))
    return "文件已保存，连接关闭异常";
  if (!strcmp(message, "authentication") || !strcmp(message, "auth"))
    return "身份验证失败";
  if (!strcmp(message, "unsafe_name") || !strcmp(message, "name"))
    return "文件名不支持";
  if (!strcmp(message, "missing") || !strcmp(message, "not_found"))
    return "来源文件不存在";
  if (!strcmp(message, "conflict"))
    return "文件请求冲突";
  if (!strcmp(message, "io"))
    return "文件读写失败";
  return "操作未完成，请重试";
}
static void warning_page(unsigned page) {
  if (page >= u.warn_total)
    return;
  u.warn_page = page;
  setlabel(u.export_warning, u.warnings[page]);
  show(u.warn_nav, u.warn_total > 1);
  sensitive(u.warn_prev, page > 0);
  sensitive(u.warn_next, page + 1 < u.warn_total);
}
// Service sends at most 380 ASCII bytes of comma-separated page numbers.
// Bound each line independently of the firmware's GTK line-wrap heuristic.
static void warnings(const char *pages, Number unlocated) {
  u.warn_total = 0;
  do {
    char *out = u.warnings[u.warn_total++];
    const size_t cap = sizeof(u.warnings[0]);
    out[0] = 0;
    if (*pages && strlen(pages) <= 17) {
      snprintf(out, cap, "第 %s 页部分笔迹损坏", pages);
      pages += strlen(pages);
    } else if (*pages) {
      strcpy(out, "以下页面部分笔迹损坏");
      for (int i = 0; i < 4 && *pages; i++) {
        size_t len = strlen(pages);
        if (len > 28) {
          len = 28;
          while (len && pages[len] != ',')
            len--;
          if (!len)
            len = 28;
        }
        size_t used = strlen(out);
        snprintf(out + used, cap - used, "\n%.*s", (int)len, pages);
        pages += len;
        pages += strspn(pages, ", ");
      }
    }
    if (unlocated) {
      size_t used = strlen(out);
      snprintf(out + used, cap - used, "%s%llu 处标注无法定位",
               used ? "\n" : "", unlocated);
    }
    if (!*out)
      strcpy(out, "部分内容无法还原");
  } while (*pages && u.warn_total < sizeof(u.warnings) / sizeof(u.warnings[0]));
  warning_page(0);
}
static void history_item(struct row *r, const Packet *p, char *line, size_t n) {
  const char *name = STR(p, "name");
  time_t seconds = (time_t)number(p, "time");
  struct tm tm;
  char timestamp[32] = "";
  if (localtime_r(&seconds, &tm))
    strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M", &tm);
  r->incoming = YES(p, "received");
  snprintf(r->outcome, sizeof r->outcome, "%s", result_label(STR(p, "result")));
  snprintf(r->label, sizeof(r->label), "%.255s\n%s · %s\n%llu 字节 · %s\n%.80s",
           name, r->incoming ? "收到" : "发送", r->outcome, number(p, "size"),
           timestamp, STR(p, "peer"));
  snprintf(line, n, "%.255s", name);
}
static void clear_recent(void) {
  u.recent_n = 0;
  for (int i = 0; i < 2; i++) {
    struct recent_list *list = &u.recent_view[i];
    for (int j = 0; j < RECENT; j++)
      show(list->rows[j], false);
    setlabel(list->empty, u.recent_ok ? "暂无传输记录" : "传输记录暂不可用");
    show(list->empty, true);
    show(list->more, false);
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
  if (IS("hello")) {
    status("%s", "");
  } else if (IS("overlay")) {
    u.overlay_enabled = YES(p, "enabled");
    u.overlay_ready = !YES(p, "starting");
    setlabel(u.overlay_button, u.overlay_enabled ? "悬浮按钮 ✓" : "悬浮按钮");
    sensitive(u.overlay_button, u.overlay_ready);
    redraw(u.overlay_button);
    if (*STR(p, "message"))
      status("%s", STR(p, "message"));
  } else if (IS("recent")) {
    u.free_bytes = number(p, "free");
    u.capacity = number(p, "total");
    u.recent_ok = YES(p, "available");
    clear_recent();
    update_rail();
  } else if (IS("recent_row") && u.recent_n < RECENT) {
    unsigned i = u.recent_n++;
    char line[320];
    history_item(&u.recent[i], p, line, sizeof line);
    for (int j = 0; j < 2; j++) {
      struct recent_list *list = &u.recent_view[j];
      show(list->empty, false);
      show(list->more, true);
      row_label(list->rows[i], line);
      show(list->rows[i], true);
      redraw(list->rows[i]);
    }
  } else if (IS("idle")) {
    bool reconnect = u.connected || u.connecting;
    u.connected = false;
    u.scanning = false;
    u.connecting = false;
    u.connected_id[0] = 0;
    u.connected_name[0] = 0;
    u.active_transfer = false;
    clear_offer();
    memset(u.nearby, 0, sizeof(u.nearby));
    render_near();
    update_rail();
    if (u.page != PEERS && u.page != HISTORY && u.page != DETAIL &&
        u.page != HISTORY_DETAIL)
      go(DISCOVER);
    setlabel(u.near_primary, "未发现设备");
    if (!u.scan_started || reconnect) {
      u.scan_started = true;
      command("discover", "");
    }
  } else if (IS("scanning")) {
    memset(u.nearby, 0, sizeof(u.nearby));
    u.scanning = true;
    u.discovery_only = YES(p, "discovery_only");
    u.connecting = false;
    u.scan_begin = now();
    setlabel(u.near_primary, u.discovery_only ? "正在通过蓝牙查找设备…" : "正在查找设备…");
    u.near_page = 0;
    render_near();
    update_rail();
    if (u.discovery_only && u.page == DISCOVER)
      status("%s", DISCOVERY_NOTE);
    else if (u.page == DISCOVER &&
        (!strcmp(u.feedback, "正在断开…") || !strcmp(u.feedback, "连接中…") ||
         !strcmp(u.feedback, "正在验证…") || !strcmp(u.feedback, DISCOVERY_NOTE)))
      status("%s", "");
  } else if (IS("candidate") || IS("candidate_lost")) {
    struct row *slot = NULL;
    for (int i = 0; i < NEAR_CAPACITY; i++) {
      struct row *r = &u.nearby[i];
      if (r->used && r->id == row) {
        slot = r;
        break;
      }
      if (!slot && !r->used)
        slot = r;
    }
    if (slot && IS("candidate_lost")) {
      if (slot->used) {
        struct row *end = &u.nearby[NEAR_CAPACITY - 1];
        if (slot != end)
          memmove(slot, slot + 1, (size_t)(end - slot) * sizeof *slot);
        memset(end, 0, sizeof *end);
        render_near();
      }
    } else if (slot) {
      slot->used = true;
      slot->id = row;
      slot->enabled = YES(p, "enabled") && !u.discovery_only;
      snprintf(slot->route, sizeof slot->route, "%.79s", STR(p, "route"));
      snprintf(slot->label, sizeof(slot->label), "%.255s",
               *name ? name : "附近设备");
      snprintf(slot->marker, sizeof(slot->marker), "%.23s", STR(p, "mark"));
      slot->automatic = YES(p, "paired");
      slot->incoming = YES(p, "incoming");
      snprintf(slot->peer, sizeof slot->peer, "%.64s", STR(p, "peer"));
      render_near();
    }
  } else if (IS("display_pin")) {
    wipe();
    const char *digits = STR(p, "code");
    if (strlen(digits) != 6 || strspn(digits, "0123456789") != 6)
      return;
    u.display_pin = true;
    u.expiry = now() + 1000 * (long long)(number(p, "seconds") > 60
                                              ? 60
                                              : number(p, "seconds"));
    show(u.pin_entry, false);
    setlabel(u.code, digits);
    go(PIN);
    status("在另一台设备上输入配对码");
  } else if (IS("pin")) {
    show(u.pin_entry, true);
    wipe();
    u.expiry = now() + 1000 * (long long)((number(p, "seconds") > 60
                                               ? 60
                                               : number(p, "seconds")));
    go(PIN);
    status("输入对方显示的六位码");
  } else if (IS("stage")) {
    u.scanning = false;
    u.connecting = true;
    render_near();
    update_rail();
    sensitive(u.stop_connect, strcmp(name, "cleaning_up") != 0);
    if (u.page != PIN)
      status("%s", "");
  } else if (IS("session")) {
    u.connected = true;
    u.connecting = false;
    u.scanning = false;
    snprintf(u.connected_id, sizeof u.connected_id, "%.64s", STR(p, "peer"));
    go(SESSION);
    clear_offer();
    snprintf(u.connected_name, sizeof(u.connected_name), "%.255s",
             *name ? name : STR(p, "peer"));
    update_rail();
    status("%s", "");
    char caption[100];
    snprintf(caption, sizeof(caption), "发送全部 %llu 页", u.export_pages);
    setlabel(u.primary, u.export_pending
                            ? (u.export_book ? "整本带标注" : caption)
                            : "选择文件");
    transfer_controls();
    setlabel(u.peer_label, u.connected_name);
    if (u.target_action)
      g.gtk_widget_queue_draw_area(u.target_action, 0, 0, 1800, 200);
    if (u.switch_device)
      g.gtk_widget_queue_draw_area(u.switch_device, 0, 0, 2400, 240);
  } else if (IS("file_offer")) {
    const char *ticket = STR(p, "transfer");
    if (strlen(ticket) != 32 || strspn(ticket, "0123456789abcdef") != 32)
      return;
    u.active_transfer = false;
    memcpy(u.ticket, ticket, 33);
    char line[360];
    Number size = number(p, "size");
    if (size >= 1048576)
      snprintf(line, sizeof(line), "%.255s\n%.1f MiB", name, size / 1048576.0);
    else if (size >= 1024)
      snprintf(line, sizeof(line), "%.255s\n%.1f KiB", name, size / 1024.0);
    else
      snprintf(line, sizeof(line), "%.255s\n%llu 字节", name, size);
    setlabel(u.offer, line);
    sensitive(u.accept, true);
    sensitive(u.reject, true);
    transfer_controls();
    go(SESSION);
  } else if (IS("file_progress")) {
    Number total = number(p, "size"), bytes = number(p, "bytes");
    if (!total || bytes > total)
      return;
    unsigned percent = (unsigned)(100.0 * (double)bytes / (double)total);
    if (!u.last_redraw || (u.percent != percent &&
                           (now() - u.last_redraw >= 1000 || bytes == total))) {
      bool start = !u.last_redraw;
      u.active_transfer = true;
      u.percent = percent;
      u.last_redraw = now();
      if (start) {
        if (*name)
          setlabel(u.offer, name);
        status("%s", "");
        if (u.page != SESSION)
          go(SESSION);
        transfer_controls();
      }
      if (u.bar)
        g.gtk_progress_bar_set_fraction((GtkProgressBar *)u.bar,
                                        (double)percent / 100.0);
      redraw(u.bar);
    }
  } else if (IS("file_saved") || IS("file_sent")) {
    u.active_transfer = false;
    u.exporting = false;
    clear_offer();
    if (IS("file_sent")) {
      u.export_pending = false;
      u.export_book = false;
      setlabel(u.primary, "选择文件");
      transfer_controls();
      clear_export_title();
    }
    status("%s", IS("file_saved") ? "已保存" : "对方已保存");
    if (!u.export_pending)
      status("%s · %s", name, IS("file_saved") ? "已保存" : "对方已保存");
  } else if (IS("files")) {
    u.books_n = 0;
    u.chosen = 0;
    u.book_page = (unsigned)number(p, "page");
    u.more_books = YES(p, "more");
    clear_rows(u.files);
    show(u.empty_files, true);
    show(u.file_previous, u.book_page > 0);
    show(u.file_next, u.more_books);
    sensitive(u.send, false);
    go(FILES);
    status("%s", name);
  } else if (IS("file_row") && u.books_n < ROWS) {
    show(u.empty_files, false);
    unsigned i = u.books_n++;
    struct row *r = &u.books[i];
    r->id = row;
    r->dir = YES(p, "directory");
    snprintf(r->label, sizeof(r->label), "%.255s", name);
    row_label(u.files[i], r->label);
    show(u.files[i], true);
    sensitive(u.files[i], true);
  } else if (IS("peers")) {
    u.peers_n = 0;
    u.peer_page = (unsigned)number(p, "page");
    u.more_peers = YES(p, "more");
    clear_rows(u.paired);
    show(u.empty_peers, true);
    show(u.peer_previous, u.peer_page > 0);
    show(u.peer_next, u.more_peers);
    go(PEERS);
    status("%s", "");
  } else if (IS("peer") && u.peers_n < ROWS) {
    const char *peer = STR(p, "peer");
    if (strlen(peer) != 64 || strspn(peer, "0123456789abcdef") != 64)
      return;
    show(u.empty_peers, false);
    unsigned i = u.peers_n++;
    struct row *r = &u.peers[i];
    memcpy(r->peer, peer, 65);
    r->automatic = YES(p, "auto");
    snprintf(r->label, sizeof(r->label), "%.255s", *name ? name : "设备");
    bool changed = false;
    for (unsigned j = 0; j < NEAR_CAPACITY; j++) {
      struct row *near = &u.nearby[j];
      if (near->used && !strcmp(near->peer, peer) && strcmp(near->label, r->label)) {
        snprintf(near->label, sizeof near->label, "%.255s", name);
        changed = true;
      }
    }
    if (changed)
      render_near();
    if (u.connected && !strcmp(u.connected_id, peer) &&
        strcmp(u.connected_name, r->label)) {
      snprintf(u.connected_name, sizeof u.connected_name, "%.255s", name);
      setlabel(u.peer_label, u.connected_name);
      redraw(u.switch_device);
      redraw(u.target_action);
    }
    for (unsigned j = 0; j < u.peers_n; j++) {
      struct row *item = &u.peers[j];
      bool conflict = false;
      for (unsigned k = 0; k < u.peers_n; k++)
        if (j != k && !strcmp(item->label, u.peers[k].label))
          conflict = true;
      char caption[430];
      snprintf(caption, sizeof(caption), "%s%s%.8s", item->label,
               conflict ? "  " : "", conflict ? item->peer : "");
      row_label(u.paired[j], caption);
      show(u.paired[j], true);
      redraw(u.paired[j]);
      sensitive(u.paired[j], true);
    }
  } else if (IS("history")) {
    u.clear_history_pending = false;
    u.history_page = (unsigned)number(p, "page");
    u.more_history = YES(p, "more");
    u.history_n = 0;
    show(u.history_previous, u.history_page > 0);
    show(u.history_next, u.more_history);
    show(u.history_clear, false);
    show(u.empty_history, true);
    for (unsigned i = 0; i < HISTORY_ROWS; i++) {
      setlabel(u.history_rows[i], "");
      sensitive(u.history_rows[i], false);
      show(u.history_rows[i], false);
    }
    go(HISTORY);
    status("%s", "");
  } else if (IS("history_row") && u.history_n < HISTORY_ROWS) {
    unsigned i = u.history_n++;
    show(u.history_clear, true);
    show(u.empty_history, false);
    char line[320];
    history_item(&u.history_data[i], p, line, sizeof line);
    row_label(u.history_rows[i], line);
    show(u.history_rows[i], true);
    redraw(u.history_rows[i]);
    sensitive(u.history_rows[i], true);
  } else if (IS("export")) {
    u.export_pending = true;
    if (u.connected)
      status("%s", "");
    u.export_book = !strcmp(STR(p, "mode"), "book");
    u.export_pages = number(p, "pages");
    snprintf(u.export_name, sizeof(u.export_name), "%.255s", name);
    char caption[100];
    snprintf(caption, sizeof(caption), "发送全部 %llu 页", u.export_pages);
    setlabel(u.primary, u.export_book ? "整本带标注" : caption);
    setlabel(u.export_title, u.export_name);
    transfer_controls();
    setlabel(u.near_export, u.export_name);
    show(u.near_export, true);
    if (u.connected)
      go(SESSION);
  } else if (IS("export_warning")) {
    status("%s", "");
    setlabel(u.warning_doc, *name ? name : u.export_name);
    if (*name)
      snprintf(u.export_name, sizeof(u.export_name), "%.255s", name);
    warnings(STR(p, "pages"), number(p, "unlocated"));
    go(EXPORT_CONFIRM);
  } else if (IS("export_queued")) {
    setlabel(u.offer, *name ? name : u.export_name);
    u.exporting = false;
    u.export_pending = false;
    u.export_book = false;
    u.export_pages = 0;
    u.export_name[0] = 0;
    u.active_transfer = true;
    clear_export_title();
    setlabel(u.primary, "选择文件");
    transfer_controls();
    status("等待接收");
  } else if (IS("exporting")) {
    if (*name)
      setlabel(u.offer, name);
    u.exporting = true;
    u.active_transfer = true;
    transfer_controls();
    status("正在准备 PDF…");
    go(SESSION);
  } else if (IS("export_error")) {
    u.exporting = false;
    u.active_transfer = false;
    if (YES(p, "reset")) {
      u.export_pending = false;
      u.export_book = false;
      u.export_pages = 0;
      u.export_name[0] = 0;
      clear_export_title();
      setlabel(u.primary, "选择文件");
    }
    transfer_controls();
    status("%s", error_label(STR(p, "message")));
    go(u.connected ? SESSION : DISCOVER);
  } else if (IS("file_error")) {
    u.active_transfer = false;
    u.exporting = false;
    clear_offer();
    status("%s", error_label(STR(p, "message")));
  } else if (IS("error")) {
    status("%s", error_label(STR(p, "message")));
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
  NEAR_PREV,
  ADD_PEER,
  CONNECT_PAIRED,
  REFRESH,
  NEAR_NEXT,
  STOP,
  REVEAL,
  CLEAR,
  DEL,
  SUBMIT,
  PICK,
  ACCEPT,
  REJECT,
  CANCEL,
  DISCONNECT,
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
  HISTORY_LIST,
  HISTORY_CLEAR,
  HISTORY_BACK,
  AUTO_RECEIVE,
  OVERLAY,
  EXPORT_ALLOW,
  EXPORT_SUMMARY,
  EXPORT_REJECT,
  NAV_BACK,
  CLOSE_SHARE,
  CHANGE_TARGET,
  TAB_ROW = 60,
  RECENT_ROW = 70,
  DIGIT = 100,
  NEAR_ROW = 120,
  BOOK_ROW = 140,
  PEER_ROW = 160,
  CHARACTER = 180,
  HISTORY_ROW = 240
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
  snprintf(counter, sizeof(counter), "%zu / %d UTF-8 字节", strlen(text), 80);
  setlabel(u.counter, counter);
}
static void compose(void) {
  u.editing = true;
  g.gtk_entry_set_max_length((GtkEntry *)u.entry, 80);
  g.gtk_entry_set_text((GtkEntry *)u.entry, "");
  text_count(u.entry, NULL);
  status("%s", "");
  go(COMPOSE);
  g.focus(u.entry);
}
static void submit_alias(void) {
  const char *s = g.text((GtkEntry *)u.entry);
  char escaped[LIMIT + 1];
  if (!*s || strlen(s) > 80 || !escape(s, escaped, sizeof(escaped))) {
    status("内容为空或过长");
    return;
  }
  if (u.editing) {
    if (command("rename", ",\"peer\":\"%s\",\"name\":\"%s\"", u.peer,
                escaped)) {
      go(PEERS);
      command("paired", ",\"page\":%u", u.peer_page);
    }
  }
  clear_private(escaped, sizeof(escaped));
}
static void action(W *button, void *data) {
  (void)button;
  int a = (int)(intptr_t)data;
  if (u.closing)
    return;
  if (a >= TAB_ROW && a < TAB_ROW + SECTIONS) {
    if (dialog_open() || u.page == PIN || u.connecting)
      return;
    u.forget = false;
    u.clear_history_pending = false;
    status("%s", "");
    int section = a - TAB_ROW;
    if (section == TRANSFERS)
      go(u.connected ? SESSION : DISCOVER);
    else if (section == PAIRED)
      command("paired", ",\"page\":0");
    else
      command("history", ",\"page\":0");
  } else if (a >= RECENT_ROW && (unsigned)(a - RECENT_ROW) < u.recent_n) {
    u.from_recent = true;
    setlabel(u.history_detail, u.recent[a - RECENT_ROW].label);
    status("%s", "");
    go(HISTORY_DETAIL);
  } else if (a >= DIGIT && a < DIGIT + 10) {
    size_t n = strlen(u.pin);
    if (u.page == PIN && !u.display_pin && u.expiry > now() && n < 6) {
      u.pin[n] = (char)('0' + a - DIGIT);
      mask();
    }
  } else if (a >= NEAR_ROW && a < NEAR_ROW + NEAR) {
    struct row *r = &u.nearby[NEAR * u.near_page + a - NEAR_ROW];
    if (u.scanning && !u.connecting && r->used && r->enabled)
      command("select", ",\"row\":%llu", r->id);
  } else if (a >= BOOK_ROW && (unsigned)(a - BOOK_ROW) < u.books_n) {
    struct row *r = &u.books[a - BOOK_ROW];
    if (r->dir)
      command("open_dir", ",\"row\":%llu", r->id);
    else {
      u.chosen = r->id;
      for (unsigned i = 0; i < u.books_n; i++) {
        struct row *item = &u.books[i];
        row_label(u.files[i], item->label);
        if (u.files[i])
          g.gtk_widget_queue_draw_area(u.files[i], 0, 0, 2400, 240);
      }
      sensitive(u.send, true);
    }
  } else if (a >= PEER_ROW && (unsigned)(a - PEER_ROW) < u.peers_n) {
    struct row *r = &u.peers[a - PEER_ROW];
    memcpy(u.peer, r->peer, 65);
    u.forget = false;
    u.auto_checked = r->automatic;
    setlabel(u.auto_button, r->automatic ? "自动接收 ✓" : "自动接收");
    bool conflict = false;
    for (unsigned i = 0; i < u.peers_n; i++)
      if (&u.peers[i] != r && !strcmp(u.peers[i].label, r->label))
        conflict = true;
    char line[460];
    snprintf(line, sizeof(line), "%s%s%.8s", r->label, conflict ? "  " : "",
             conflict ? r->peer : "");
    setlabel(u.detail, line);
    go(DETAIL);
    status("%s", "");
  } else if (a >= HISTORY_ROW && (unsigned)(a - HISTORY_ROW) < u.history_n) {
    u.clear_history_pending = false;
    status("%s", "");
    u.from_recent = false;
    setlabel(u.history_detail, u.history_data[a - HISTORY_ROW].label);
    go(HISTORY_DETAIL);
  } else if (a >= CHARACTER && a < CHARACTER + 40) {
    char key[2] = {keys[u.layout][a - CHARACTER], 0};
    edit_insert(key);
  } else
    switch (a) {
    case NAV_BACK: {
      int next = u.page == DETAIL           ? RETURN_PEERS
                 : u.page == HISTORY_DETAIL ? HISTORY_BACK
                 : u.page == COMPOSE        ? EDIT_BACK
                 : u.page == PIN            ? STOP
                                            : BACK;
      action(NULL, (void *)(intptr_t)next);
      break;
    }
    case ADD_PEER:
      if (u.connected || u.connecting)
        break;
      status("%s", "");
      u.near_page = 0;
      render_near();
      go(DISCOVER);
      if (!u.scanning)
        command("discover", "");
      break;
    case CONNECT_PAIRED: {
      struct row *r = online_row(u.peer);
      if (!r || u.connecting)
        break;
      unsigned routes = 0;
      for (unsigned i = 0; i < NEAR_CAPACITY; i++) {
        struct row *choice = &u.nearby[i];
        if (choice->used && choice->enabled && !strcmp(choice->peer, u.peer))
          routes++;
      }
      if (routes > 1) {
        u.near_page = (unsigned)(r - u.nearby) / NEAR;
        go(DISCOVER);
        render_near();
        status("请选择此设备的连接方式");
      } else if (command("select", ",\"row\":%llu", r->id))
        go(DISCOVER);
      break;
    }
    case CHANGE_TARGET:
      if (!u.active_transfer && !*u.ticket && u.export_pending)
        command("disconnect", "");
      break;
    case CLOSE_SHARE:
    case EXIT:
      finish();
      break;
    case REFRESH:
      if (!u.connected && !u.connecting) {
        status("%s", "");
        command("discover", "");
      }
      break;
    case NEAR_PREV:
      if (u.near_page) {
        u.near_page--;
        render_near();
      }
      break;
    case NEAR_NEXT: {
      for (unsigned i = (u.near_page + 1) * NEAR; i < NEAR_CAPACITY; i++)
        if (u.nearby[i].used) {
          u.near_page = i / NEAR;
          render_near();
          break;
        }
      break;
    }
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
    case EXPORT_SUMMARY:
    case PICK:
      if (u.export_pending) {
        const char *mode = u.export_book
                               ? (a == EXPORT_SUMMARY ? ",\"mode\":\"summary\""
                                                      : ",\"mode\":\"book\"")
                               : "";
        if (command("send_export", mode)) {
          u.exporting = true;
          u.active_transfer = true;
          transfer_controls();
        }
      } else
        command("browse", ",\"page\":0");
      break;
    case REJECT:
    case ACCEPT:
      if (*u.ticket && command(a == ACCEPT ? "accept" : "reject",
                               ",\"transfer\":\"%s\"", u.ticket)) {
        u.active_transfer = a == ACCEPT;
        clear_offer();
      }
      break;
    case CANCEL:
      command("cancel", "");
      clear_offer();
      break;
    case DISCONNECT:
      if (u.active_transfer || *u.ticket) {
        status("请先结束当前任务");
        break;
      }
      command("disconnect", "");
      status("正在断开…");
      break;
    case BACK:
      u.clear_history_pending = false;
      status("%s", u.active_transfer ? "传输中" : "");
      go(u.connected ? SESSION : DISCOVER);
      break;
    case NEXT:
    case PREVIOUS: {
      if (u.page == EXPORT_CONFIRM) {
        warning_page(a == NEXT ? u.warn_page + 1 : u.warn_page - 1);
        break;
      }
      bool files = u.page == FILES, history = u.page == HISTORY;
      unsigned page = history ? u.history_page
                      : files ? u.book_page
                              : u.peer_page;
      if (a == NEXT && (history ? u.more_history
                        : files ? u.more_books
                                : u.more_peers))
        page++;
      else if (a == PREVIOUS && page)
        page--;
      else
        break;
      command(history ? "history"
              : files ? "browse"
                      : "paired",
              ",\"page\":%u", page);
      break;
    }
    case UP:
      command("up", "");
      break;
    case SEND:
      if (u.chosen && command("send_book", ",\"row\":%llu", u.chosen)) {
        u.active_transfer = true;
        for (unsigned i = 0; i < u.books_n; i++)
          if (u.books[i].id == u.chosen)
            setlabel(u.offer, u.books[i].label);
        transfer_controls();
        go(SESSION);
        status("正在准备文件…");
      }
      break;
    case RETURN_PEERS:
      status("%s", "");
      go(PEERS);
      break;
    case FORGET:
      if (!u.forget) {
        u.forget = true;
        status("再次点击忘记以确认，已收书籍将保留");
      } else if (command("forget", ",\"peer\":\"%s\"", u.peer)) {
        go(PEERS);
      }
      break;
    case RENAME:
      compose();
      break;
    case EDIT_DONE:
      submit_alias();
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
    case HISTORY_LIST:
      u.clear_history_pending = false;
      command("history", ",\"page\":0");
      break;
    case HISTORY_BACK:
      if (u.from_recent) {
        u.from_recent = false;
        go(u.connected ? SESSION : DISCOVER);
        break;
      }
      u.clear_history_pending = false;
      status("%s", "");
      go(HISTORY);
      break;
    case HISTORY_CLEAR:
      if (u.clear_history_pending) {
        u.clear_history_pending = false;
        command("clear_history", "");
      } else {
        u.clear_history_pending = true;
        status("再次点击清空历史");
      }
      break;
    case OVERLAY:
      if (u.overlay_ready && !dialog_open()) {
        status("%s", "");
        command("overlay", ",\"enabled\":%s",
                u.overlay_enabled ? "false" : "true");
      }
      break;
    case AUTO_RECEIVE:
      for (unsigned i = 0; i < u.peers_n; i++)
        if (!strcmp(u.peers[i].peer, u.peer)) {
          struct row *r = &u.peers[i];
          if (command("auto_receive", ",\"peer\":\"%s\",\"enabled\":%s", u.peer,
                      r->automatic ? "false" : "true")) {
            r->automatic = !r->automatic;
            u.auto_checked = r->automatic;
            setlabel(u.auto_button, r->automatic ? "自动接收 ✓" : "自动接收");
          }
        }
      break;
    case EXPORT_ALLOW:
    case EXPORT_REJECT:
      command("confirm_export",
              a == EXPORT_ALLOW ? ",\"allow\":true" : ",\"allow\":false");
      go(SESSION);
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
  if (u.scanning && u.scan_begin && now() - u.scan_begin >= 5000) {
    u.scan_begin = 0;
    setlabel(u.near_primary, u.discovery_only ? "未发现蓝牙设备" : "未发现设备");
    update_rail();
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
static gboolean touch_down(W *widget, void *event, void *data) {
  (void)widget;
  (void)data;
  if (g.gdk_event_get_coords(event, &u.touch_x, &u.touch_y))
    u.touch_at = now();
  return 0;
}
static gboolean touch_up(W *widget, void *event, void *data) {
  (void)widget;
  (void)data;
  double x, y;
  if (!u.touch_at || now() - u.touch_at > 1500 ||
      !g.gdk_event_get_coords(event, &x, &y))
    return 0;
  u.touch_at = 0;
  double dx = x - u.touch_x, dy = y - u.touch_y;
  if ((dx > 100 || dx < -100) && (dx > 0 ? dx : -dx) > (dy > 0 ? dy : -dy)) {
    if (u.page == DISCOVER) {
      if (dx < 0)
        CLICK(NEAR_NEXT);
      else
        CLICK(NEAR_PREV);
    } else if (u.page == FILES || u.page == PEERS || u.page == HISTORY ||
               u.page == EXPORT_CONFIRM)
      CLICK(dx < 0 ? NEXT : PREVIOUS);
    else
      return 0;
    return 1;
  }
  if (dy > 120 && u.page == DISCOVER && dx > -100 && dx < 100) {
    CLICK(REFRESH);
    return 1;
  }
  return 0;
}
static void gestures(W *widget) {
  g.gtk_widget_add_events(widget, (1 << 8) | (1 << 9));
  g.g_signal_connect_data(widget, "button-press-event", (GCallback)touch_down,
                          NULL, NULL, 0);
  g.g_signal_connect_data(widget, "button-release-event", (GCallback)touch_up,
                          NULL, NULL, 0);
}
static void pack(W *box, W *child, int fill) {
  g.gtk_box_pack_start((GtkBox *)box, child, fill, 1, 5);
}
static W *grid(W *parent, int rows, int cols, int expand) {
  W *t = g.gtk_table_new(rows, cols, 1);
  pack(parent, t, expand);
  return t;
}
#include "settings.h"
static W *footer(W *page) {
  W *box = c.hbox(1, 0);
  pack(page, box, 0);
  return box;
}
static W *button(W *t, int row, int col, const char *name, int a) {
  W *b = g.gtk_button_new_with_label(name);
  bool tab = a >= TAB_ROW && a < TAB_ROW + SECTIONS;
  bool entry =
      tab || (a >= RECENT_ROW && a < RECENT_ROW + RECENT) || a == OVERLAY ||
      a == AUTO_RECEIVE || a == RENAME || a == FORGET || a == ADD_PEER ||
      a == CONNECT_PAIRED || a == DISCONNECT || a == PICK ||
      a == EXPORT_REJECT || a == EXPORT_ALLOW || a == EXPORT_SUMMARY ||
      a == ACCEPT || a == REJECT || a == CHANGE_TARGET || a == CLOSE_SHARE ||
      a == CANCEL || (a >= NEAR_ROW && a < CHARACTER) || a >= HISTORY_ROW;
  int height = tab                                ? 188
               : (a >= BOOK_ROW && a < CHARACTER) ? 143
                                                  : (entry ? 174 : 127);
  g.set(b, "height-request", height, "relief", 2, "can-focus", 0, NULL);
  if (entry || a == NAV_BACK || a == EXIT)
    g.g_signal_connect_data(b, "expose-event", (GCallback)paint_control,
                            (void *)(intptr_t)a, NULL, 0);
  if (row < 0)
    pack(t, b, 1);
  else
    g.gtk_table_attach_defaults((GtkTable *)t, b, col, col + 1, row, row + 1);
  if ((a >= BOOK_ROW && a < CHARACTER) || a >= HISTORY_ROW)
    g.set(b, "xalign", 0.0f, NULL);
  gestures(b);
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
  // GTK 2 on Scribe can reserve one full line per glyph when wrapping
  // before allocation. Newlines are explicit. Keep long basenames legible.
  g.set(w, "wrap", 0, "ellipsize", 2, "selectable", 0, NULL);
  pack(box, w, fill);
  return w;
}
static void recent_block(W *parent, int which) {
  struct recent_list *list = &u.recent_view[which];
  W *gap = label(parent, "", 0);
  g.set(gap, "height-request", 92, NULL);
  W *t = grid(parent, 1, 8, 0);
  W *title = g.gtk_label_new("最近传输");
  g.set(title, "xalign", 0.0f, NULL);
  g.gtk_widget_set_name(title, "section-title");
  g.gtk_table_attach_defaults((GtkTable *)t, title, 0, 7, 0, 1);
  list->more = button(t, 0, 7, "全部", HISTORY_LIST);
  rule(parent);
  list->empty = label(parent, "暂无传输记录", 0);
  g.set(list->empty, "xalign", 0.0f, "height-request", 140, NULL);
  g.gtk_widget_set_name(list->empty, "mercury-status");
  t = grid(parent, RECENT, 1, 0);
  for (int i = 0; i < RECENT; i++)
    list->rows[i] = button(t, i, 0, "", RECENT_ROW + i);
}
static W *settings_body(W *v) {
  W *body = c.hbox(0, 0);
  pack(v, body, 1);
  u.sidebar = c.hbox(0, 0);
  pack(body, u.sidebar, 0);
  W *rail = g.gtk_vbox_new(0, 0);
  g.set(rail, "width-request", 478, NULL);
  pack(u.sidebar, rail, 0);
  W *t = grid(rail, SECTIONS, 1, 0);
  const char *const titles[SECTIONS] = {"文件传输", "已配对设备", "传输历史"};
  for (int i = 0; i < SECTIONS; i++)
    u.tabs[i] = button(t, i, 0, titles[i], TAB_ROW + i);
  label(rail, "", 1);
  t = grid(rail, 1, 1, 0);
  u.overlay_button = button(t, 0, 0, "悬浮按钮", OVERLAY);
  sensitive(u.overlay_button, false);
  u.rail_state = g.gtk_drawing_area_new();
  g.set(u.rail_state, "height-request", 306, NULL);
  g.gtk_widget_set_name(u.rail_state, "mercury-status");
  g.g_signal_connect_data(u.rail_state, "expose-event", (GCallback)rail_draw,
                          NULL, NULL, 0);
  pack(rail, u.rail_state, 0);
  W *line = g.gtk_drawing_area_new();
  g.set(line, "width-request", 2, NULL);
  g.g_signal_connect_data(line, "expose-event", (GCallback)rule_draw, NULL,
                          NULL, 0);
  pack(u.sidebar, line, 0);
  W *gap = g.gtk_label_new("");
  g.set(gap, "width-request", 30, NULL);
  pack(u.sidebar, gap, 0);
  return body;
}
static void screen(void) {
  W *window = u.window = g.gtk_window_new(GTK_WINDOW_TOPLEVEL);
  g.gtk_window_set_title((GtkWindow *)window, TITLE);
  gestures(window);
  g.gtk_window_set_default_size((GtkWindow *)window, c.screen_width(),
                                c.screen_height());
  g.gtk_container_set_border_width((GtkContainer *)window, 58);
  g.g_signal_connect_data(window, "delete-event", (GCallback)close_window, NULL,
                          NULL, 0);
  g.g_signal_connect_data(window, "unmap", (GCallback)unmap, NULL, NULL, 0);
  g.gtk_rc_parse_string(
      "style \"reader\" { font_name=\"Amazon Ember,STHeiti 14\" "
      "bg[NORMAL]=\"#ffffff\" fg[NORMAL]=\"#000000\" bg[PRELIGHT]=\"#ffffff\" "
      "bg[ACTIVE]=\"#d0d0d0\" } "
      "class \"*\" style \"reader\" "
      "style \"heading\" { font_name=\"Amazon Ember,STHeiti Bold 18\" } "
      "widget \"*mercury-title\" style \"heading\" widget \"*dialog-title\" "
      "style \"heading\" "
      "style \"section\" { font_name=\"Amazon Ember,STHeiti Bold 14\" } "
      "widget \"*section-title\" style \"section\" "
      "style \"note\" { font_name=\"Amazon Ember,STHeiti 13\" "
      "fg[NORMAL]=\"#363636\" } "
      "widget \"*mercury-status\" style \"note\" "
      "style \"digits\" { font_name=\"Amazon Ember Bold 28\" } "
      "widget \"*pair-code\" style \"digits\" "
      "style \"border\" { bg[NORMAL]=\"#1a1a1a\" } widget \"*dialog-border\" "
      "style \"border\"");
  W *v = g.gtk_vbox_new(0, 4);
  g.gtk_container_add((GtkContainer *)window, v);
  W *top = grid(v, 1, 12, 0);
  u.nav_back = button(top, 0, 0, "返回", NAV_BACK);
  u.head = g.gtk_label_new("Mercury");
  g.gtk_widget_set_name(u.head, "mercury-title");
  g.gtk_table_attach_defaults((GtkTable *)top, u.head, 1, 11, 0, 1);
  button(top, 0, 11, "关闭", EXIT);
  rule(v);
  u.status = label(v, "", 0);
  g.set(u.status, "xalign", 0.0f, NULL);
  g.gtk_widget_set_name(u.status, "mercury-status");
  W *body = settings_body(v);
  u.pages = g.gtk_notebook_new();
  g.set(u.pages, "show-tabs", 0, "show-border", 0, NULL);
  pack(body, u.pages, 1);
  W *p = page();
  u.near_export = label(p, "", 0);
  g.set(u.near_export, "xalign", 0.0f, NULL);
  W *t = grid(p, 1, 8, 0);
  W *near = g.gtk_label_new("附近设备");
  g.set(near, "xalign", 0.0f, NULL);
  g.gtk_widget_set_name(near, "section-title");
  g.gtk_table_attach_defaults((GtkTable *)t, near, 0, 5, 0, 1);
  u.near_prev = button(t, 0, 5, "‹", NEAR_PREV);
  u.near_next = button(t, 0, 6, "›", NEAR_NEXT);
  u.refresh = button(t, 0, 7, "刷新", REFRESH);
  u.stop_connect = button(t, 0, 7, "取消", STOP);
  rule(p);
  u.near_primary = label(p, "正在查找设备…", 0);
  g.set(u.near_primary, "xalign", 0.0f, "height-request", 140, NULL);
  g.gtk_widget_set_name(u.near_primary, "mercury-status");
  t = g.gtk_table_new(NEAR, 1, 0);
  pack(p, t, 0);
  for (int i = 0; i < NEAR; i++)
    u.device[i] = button(t, i, 0, "", NEAR_ROW + i);
  recent_block(p, 0);
  label(p, "", 1);
  p = page();
  u.code = label(p, "", 1);
  g.gtk_widget_set_name(u.code, "pair-code");
  u.pin_entry = g.gtk_vbox_new(0, 0);
  pack(p, u.pin_entry, 1);
  p = u.pin_entry;
  t = grid(p, 4, 3, 1);
  for (int i = 0; i < 9; i++) {
    char digit[] = {(char)('1' + i), 0};
    button(t, i / 3, i % 3, digit, DIGIT + i + 1);
  }
  button(t, 3, 0, "清空", CLEAR);
  button(t, 3, 1, "0", DIGIT);
  button(t, 3, 2, "退格", DEL);
  t = grid(p, 1, 2, 0);
  button(t, 0, 0, "查看 / 隐藏", REVEAL);
  u.submit = button(t, 0, 1, "确认", SUBMIT);
  p = page();
  u.session_list = g.gtk_vbox_new(0, 0);
  pack(p, u.session_list, 1);
  t = grid(u.session_list, 2, 1, 0);
  u.switch_device = button(t, 0, 0, "切换设备", DISCONNECT);
  button(t, 1, 0, "发送文件", PICK);
  recent_block(u.session_list, 1);
  u.session_dialog = g.gtk_vbox_new(0, 0);
  pack(p, u.session_dialog, 1);
  W *sheet = panel(u.session_dialog, &u.dialog_title, "分享");
  u.export_title = label(sheet, "", 0);
  u.offer = label(sheet, "", 0);
  u.peer_label = label(sheet, "", 0);
  g.set(u.export_title, "xalign", 0.0f, "max-width-chars", 26, NULL);
  g.set(u.offer, "xalign", 0.0f, "max-width-chars", 26, NULL);
  g.set(u.peer_label, "xalign", 0.0f, "max-width-chars", 26, NULL);
  g.gtk_widget_set_name(u.peer_label, "mercury-status");
  u.target_action = button(footer(sheet), -1, 0, "发送至", CHANGE_TARGET);
  u.bar = g.gtk_progress_bar_new();
  g.set(u.bar, "height-request", 98, NULL);
  g.gtk_widget_set_name(u.bar, "mercury-status");
  g.g_signal_connect_data(u.bar, "expose-event", (GCallback)progress_draw, NULL,
                          NULL, 0);
  pack(sheet, u.bar, 0);
  t = u.receive_controls = footer(sheet);
  u.reject = button(t, -1, 0, "拒绝", REJECT);
  u.accept = button(t, -1, 1, "接收", ACCEPT);
  t = u.dialog_buttons = footer(sheet);
  u.dismiss_share = button(t, -1, 0, "取消", CLOSE_SHARE);
  u.summary = button(t, -1, 1, "标注汇总", EXPORT_SUMMARY);
  u.primary = button(t, -1, 2, "发送", PICK);
  t = footer(sheet);
  u.cancel_transfer = button(t, -1, 1, "取消任务", CANCEL);
  p = page();
  u.entry = g.gtk_entry_new();
  g.set(u.entry, "height-request", 125, "truncate-multiline", 0, NULL);
  pack(p, u.entry, 0);
  u.counter = label(p, "", 0);
  g.g_signal_connect_data(u.entry, "changed", (GCallback)text_count, NULL, NULL,
                          0);
  t = grid(p, 1, 2, 0);
  button(t, 0, 0, "系统键盘", SYSTEM);
  button(t, 0, 1, "保存", EDIT_DONE);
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
  u.empty_files = label(p, "此文件夹中没有可发送的文档", 0);
  t = grid(p, ROWS, 1, 0);
  for (int i = 0; i < ROWS; i++)
    u.files[i] = button(t, i, 0, "—", BOOK_ROW + i);
  pack(p, c.align(0, 0, 0, 0), 1);
  t = footer(p);
  button(t, -1, 1, "上级", UP);
  u.file_previous = button(t, -1, 2, "上页", PREVIOUS);
  u.file_next = button(t, -1, 3, "下页", NEXT);
  u.send = button(t, -1, 4, "发送", SEND);
  p = page();
  t = grid(p, 1, 1, 0);
  u.add_peer = button(t, 0, 0, "配对新设备", ADD_PEER);
  u.empty_peers = label(p, "暂无已配对设备", 0);
  t = grid(p, ROWS, 1, 0);
  for (int i = 0; i < ROWS; i++)
    u.paired[i] = button(t, i, 0, "—", PEER_ROW + i);
  W *peer_space = c.align(0, 0, 0, 0);
  pack(p, peer_space, 1);
  t = footer(p);
  u.peer_previous = button(t, -1, 1, "上页", PREVIOUS);
  u.peer_next = button(t, -1, 2, "下页", NEXT);
  p = page();
  u.detail = label(p, "", 0);
  g.set(u.detail, "xalign", 0.0f, "height-request", 140, NULL);
  g.gtk_widget_set_name(u.detail, "section-title");
  rule(p);
  t = grid(p, 4, 1, 0);
  u.peer_connect = button(t, 0, 0, "连接设备", CONNECT_PAIRED);
  button(t, 1, 0, "更改名称", RENAME);
  u.auto_button = button(t, 2, 0, "自动接收", AUTO_RECEIVE);
  u.forget_button = button(t, 3, 0, "忘记设备", FORGET);
  p = page();
  u.empty_history = label(p, "暂无传输记录", 0);
  W *empty[] = {u.empty_files, u.empty_peers, u.empty_history};
  for (int i = 0; i < 3; i++) {
    g.set(empty[i], "xalign", 0.0f, "height-request", 140, NULL);
    g.gtk_widget_set_name(empty[i], "mercury-status");
  }
  t = grid(p, HISTORY_ROWS, 1, 0);
  for (int i = 0; i < HISTORY_ROWS; i++)
    u.history_rows[i] = button(t, i, 0, "", HISTORY_ROW + i);
  label(p, "", 1);
  t = footer(p);
  u.history_previous = button(t, -1, 1, "‹", PREVIOUS);
  u.history_next = button(t, -1, 2, "›", NEXT);
  u.history_clear = button(t, -1, 3, "清空", HISTORY_CLEAR);
  p = page();
  u.history_detail = label(p, "", 0);
  g.set(u.history_detail, "xalign", 0.0f, "ypad", 40, NULL);
  p = page();
  u.warn_wrap = g.gtk_vbox_new(0, 0);
  pack(p, u.warn_wrap, 1);
  sheet = panel(u.warn_wrap, &u.warning_title, "部分标注无法导出");
  u.warning_doc = label(sheet, "", 0);
  g.set(u.warning_doc, "xalign", 0.0f, "max-width-chars", 25, NULL);
  u.export_warning = label(sheet, "", 0);
  g.set(u.export_warning, "xalign", 0.0f, "max-width-chars", 25, NULL);
  t = footer(sheet);
  u.warn_nav = t;
  u.warn_prev = button(t, -1, 0, "上一页", PREVIOUS);
  u.warn_next = button(t, -1, 1, "下一页", NEXT);
  t = footer(sheet);
  button(t, -1, 0, "取消", EXPORT_REJECT);
  button(t, -1, 1, "仍然发送", EXPORT_ALLOW);
  clear_offer();
  render_near();
  g.gtk_widget_show_all(window);
  u.recent_ok = true;
  clear_recent();
  show(u.near_export, false);
  show(u.warn_nav, false);
  for (int i = 0; i < 3; i++)
    show(empty[i], false);
  show(u.status, false);
  render_near();
  transfer_controls();
  go(DISCOVER);
}

static bool start_agent(void) {
  struct sockaddr_un address = {.sun_family = AF_UNIX,
                                .sun_path =
                                    "/pdata/peer-transfer-demo/mercury.sock"};
  long long until = now() + 3000;
  do {
    channel = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (channel >= 0 &&
        connect(channel, (struct sockaddr *)&address, sizeof(address)) == 0)
      return fcntl(channel, F_SETFL, O_NONBLOCK) == 0 && post("hello", "");
    if (channel >= 0)
      close(channel);
    channel = -1;
    usleep(100000);
  } while (now() < until && !ending);
  return false;
}
static bool stop_agent(void) {
  if (channel >= 0)
    close(channel);
  channel = -1;
  return true;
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
  if (!resolve_api(&g, glib, object, gdk, gtk) || !load_cairo() ||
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
  g.g_io_channel_unref(io);
  g.gtk_widget_destroy(u.window);
  return stop_agent() && u.done ? 0 : 5;
}
