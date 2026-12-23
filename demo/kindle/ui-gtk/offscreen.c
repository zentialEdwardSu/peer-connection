// Firmware layout smoke test. Synthetic events only. No foreground window,
// sockets, service, book data, input capture or radio operations.
#define main app_main
#include "main.c"
#undef main
#undef NDEBUG
#include <assert.h>

static W *(*offscreen_new)(void);
static void *(*get_pixels)(void *);
static int (*save_pixels)(void *, const char *, const char *, void *, ...);
static int (*iteration)(int);
static int (*screen_width)(void), (*screen_height)(void);
static void (*unref_object)(void *);
static void skip_wm_title(GtkWindow *w, const char *s) {
  (void)w;
  (void)s;
}
static W *offscreen(int type) {
  (void)type;
  return offscreen_new();
}
static void feed(const char *data) {
  Packet packet;
  snprintf(packet.data, sizeof packet.data, "%s", data);
  assert(parse(&packet, strlen(packet.data)));
  incoming(&packet);
}
static void save_screen(const char *name) {
  for (int i = 0; i < 32; i++) {
    for (int j = 0; j < 16 && iteration(0); j++) {
    }
    usleep(4000);
  }
  GtkAllocation allocation;
  g.gtk_widget_get_allocation(u.window, &allocation);
  printf("%s %dx%d\n", name, allocation.width, allocation.height);
  void *pixels = get_pixels(u.window);
  assert(pixels && save_pixels(pixels, name, "png", NULL, NULL));
  unref_object(pixels);
  assert(allocation.width <= screen_width() &&
         allocation.height <= screen_height());
}
int main(int argc, char **argv) {
  void *glib = load_library("libglib-2.0.so.0");
  void *object = load_library("libgobject-2.0.so.0");
  void *gdk = load_library("libgdk-x11-2.0.so.0");
  void *gtk = load_library("libgtk-x11-2.0.so.0");
  if (!resolve_api(&g, glib, object, gdk, gtk) || !load_cairo() ||
      !load_symbol(gtk, "gtk_offscreen_window_new", &offscreen_new) ||
      !load_symbol(gtk, "gtk_offscreen_window_get_pixbuf", &get_pixels) ||
      !load_symbol(gtk, "gdk_pixbuf_save", &save_pixels) ||
      !load_symbol(gtk, "gtk_main_iteration_do", &iteration) ||
      !load_symbol(gdk, "gdk_screen_width", &screen_width) ||
      !load_symbol(gdk, "gdk_screen_height", &screen_height) ||
      !load_symbol(object, "g_object_unref", &unref_object) ||
      !g.gtk_init_check(&argc, &argv))
    return 2;
  g.gtk_window_new = offscreen;
  g.gtk_window_set_title = skip_wm_title;
  printf("display %dx%d\n", screen_width(), screen_height());
  // The firmware style engine attempts a WM property on the offscreen
  // pixmap. Bound this exception to this synthetic, offscreen test.
  void (*trap_push)(void) = NULL;
  int (*trap_pop)(void) = NULL;
  assert(load_symbol(gdk, "gdk_error_trap_push", &trap_push));
  assert(load_symbol(gdk, "gdk_error_trap_pop", &trap_pop));
  trap_push();
  screen();
  feed("{\"v\":1,\"gen\":0,\"event\":\"hello\"}");
  feed("{\"v\":1,\"gen\":0,\"event\":\"overlay\",\"enabled\":true,\"starting\":"
       "false}");
  assert(u.overlay_enabled && u.overlay_ready);
  feed("{\"v\":1,\"gen\":1,\"event\":\"scanning\"}");
  feed("{\"v\":1,\"gen\":1,\"event\":\"recent\",\"total\":28893708288,\"free\":"
       "16564199424,\"available\":true}");
  feed("{\"v\":1,\"gen\":1,\"event\":\"recent_row\",\"name\":\"手写笔记.pdf\","
       "\"received\":false,\"result\":\"sent\",\"size\":3766838,\"time\":"
       "1707721990,\"peer\":\"Windows\"}");
  feed("{\"v\":1,\"gen\":1,\"event\":\"recent_row\",\"name\":\"十二月读书计划."
       "azw3\",\"received\":true,\"result\":\"saved\",\"size\":3766838,"
       "\"time\":1707721990,\"peer\":\"Windows\"}");
  feed("{\"v\":1,\"gen\":1,\"event\":\"recent_row\",\"name\":\"课程讲义.pdf\","
       "\"received\":true,\"result\":\"cancelled\",\"size\":3766838,\"time\":"
       "1707721990,\"peer\":\"Windows\"}");
  feed("{\"v\":1,\"gen\":1,\"event\":\"candidate\",\"row\":1,\"enabled\":true,"
       "\"paired\":true,\"name\":\"Windows\",\"peer\":"
       "\"0123456789012345678901234567890101234567890123456789012345678901\"}");
  feed("{\"v\":1,\"gen\":1,\"event\":\"candidate\",\"row\":2,\"enabled\":true,"
       "\"paired\":false,\"name\":\"设备 D827\"}");
  u.scan_begin = 0;
  save_screen("ready.png");
  feed("{\"v\":1,\"gen\":1,\"event\":\"peers\",\"page\":0,\"more\":false}");
  feed("{\"v\":1,\"gen\":1,\"event\":\"peer\",\"name\":\"Windows\",\"peer\":"
       "\"0123456789012345678901234567890101234567890123456789012345678901\","
       "\"auto\":true}");
  feed("{\"v\":1,\"gen\":1,\"event\":\"peer\",\"name\":\"Android\",\"peer\":"
       "\"1098765432109876543210987654321010987654321098765432109876543210\","
       "\"auto\":false}");
  save_screen("paired.png");
  CLICK(PEER_ROW);
  save_screen("device.png");
  feed("{\"v\":1,\"gen\":1,\"event\":\"peers\",\"page\":1,\"more\":true}");
  for (int i = 1; i <= ROWS; i++) {
    char item[300];
    snprintf(item, sizeof item,
             "{\"v\":1,\"gen\":1,\"event\":\"peer\",\"name\":\"书房电脑 "
             "%02d\",\"peer\":\"%064x\",\"auto\":false}",
             i, i);
    feed(item);
  }
  assert(u.peers_n == ROWS);
  feed("{\"v\":1,\"gen\":1,\"event\":\"overlay\",\"enabled\":false,"
       "\"starting\":false}");
  save_screen("paired-full.png");
  feed("{\"v\":1,\"gen\":1,\"event\":\"overlay\",\"enabled\":true,\"starting\":"
       "false}");
  CLICK(TAB_ROW + TRANSFERS);
  for (int i = 3; i <= 8; i++) {
    char candidate[180];
    snprintf(candidate, sizeof(candidate),
             "{\"v\":1,\"gen\":1,\"event\":\"candidate\","
             "\"row\":%d,\"name\":\"设备 %d\",\"enabled\":true}",
             i, i);
    feed(candidate);
  }
  feed("{\"v\":1,\"gen\":1,\"event\":\"export\",\"name\":"
       "\"一份很长的中文学校课程笔记本和插画课程的总结文件.pdf\","
       "\"pages\":16,\"mode\":\"notebook\"}");
  save_screen("long.png");
  CLICK(NEAR_NEXT);
  assert(u.near_page == 1);
  CLICK(NEAR_PREV);
  assert(!u.near_page);
  feed("{\"v\":1,\"gen\":1,\"event\":\"export_error\",\"message\":"
       "\"cancelled\",\"reset\":true}");
  feed("{\"v\":1,\"gen\":1,\"event\":\"session\",\"name\":\"Windows\",\"peer\":"
       "\"0123456789012345678901234567890101234567890123456789012345678901\"}");
  save_screen("connected.png");
  feed("{\"v\":1,\"gen\":1,\"event\":\"files\",\"page\":1,\"more\":true,"
       "\"name\":\"documents\"}");
  for (int i = 1; i <= ROWS; i++) {
    char item[280];
    snprintf(
        item, sizeof item,
        "{\"v\":1,\"gen\":1,\"event\":\"file_row\",\"row\":%d,\"name\":"
        "\"经典作品选读与读书笔记·修订第 %02d 册.pdf\",\"directory\":false}",
        i, i);
    feed(item);
  }
  assert(u.books_n == ROWS);
  CLICK(BOOK_ROW + 1);
  save_screen("files.png");
  CLICK(NAV_BACK);
  feed("{\"v\":1,\"gen\":1,\"event\":\"export\",\"name\":\"手写笔记.pdf\","
       "\"pages\":16,\"mode\":\"notebook\"}");
  save_screen("send.png");
  feed("{\"v\":1,\"gen\":1,\"event\":\"export\",\"name\":\"阅读笔记.pdf\","
       "\"pages\":0,\"mode\":\"book\"}");
  save_screen("book.png");
  feed("{\"v\":1,\"gen\":1,\"event\":\"export_warning\",\"pages\":\"12, "
       "15\",\"name\":\"手写笔记.pdf\",\"unlocated\":1}");
  save_screen("missing.png");
  feed("{\"v\":1,\"gen\":1,\"event\":\"export_warning\",\"pages\":\"1, 2, 3, "
       "4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, "
       "23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, "
       "40, 41, 42, 43, 44\",\"name\":\"课堂讲义.pdf\",\"unlocated\":1}");
  save_screen("many.png");
  feed("{\"v\":1,\"gen\":1,\"event\":\"export_error\",\"message\":"
       "\"cancelled\",\"reset\":true}");
  feed("{\"v\":1,\"gen\":1,\"event\":\"session\",\"name\":\"Windows\"}");
  feed("{\"v\":1,\"gen\":1,\"event\":\"file_offer\",\"transfer\":"
       "\"01234567890123456789012345678901\",\"name\":\"读书笔记.pdf\","
       "\"size\":3623549}");
  save_screen("receive.png");
  u.active_transfer = true;
  clear_offer();
  feed("{\"v\":1,\"gen\":1,\"event\":\"file_progress\",\"name\":\"读书笔记."
       "pdf\",\"size\":3623549,\"bytes\":2152000}");
  save_screen("progress.png");
  feed(
      "{\"v\":1,\"gen\":1,\"event\":\"file_saved\",\"name\":\"读书笔记.pdf\"}");
  feed("{\"v\":1,\"gen\":1,\"event\":\"history\",\"more\":false,\"page\":0}");
  feed("{\"v\":1,\"gen\":1,\"event\":\"history_row\",\"name\":\"手写笔记.pdf\","
       "\"received\":true,\"result\":\"saved\",\"size\":8192,\"time\":1,"
       "\"peer\":\"Windows\"}");
  feed("{\"v\":1,\"gen\":1,\"event\":\"history_row\",\"name\":\"读书笔记.pdf\","
       "\"received\":false,\"result\":\"sent\",\"size\":3623549,\"time\":2,"
       "\"peer\":\"Windows\"}");
  save_screen("history.png");
  int wm = trap_pop();
  if (wm)
    printf("offscreen WM property error %d\n", wm);
  assert(wm == 0 || wm == 3);
  return 0;
}
