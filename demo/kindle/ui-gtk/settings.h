/* The same GtkButton owns focus, hit testing and the accessible name.
 * Cairo supplies monochrome strokes where the default desktop theme would
 * paint a bevel. Pango uses the installed Ember and CJK fonts. */
#pragma once

static void path_box(cairo_t *cr, double x, double y, double w, double h) {
  c.move_to(cr, x, y);
  c.line_to(cr, x + w, y);
  c.line_to(cr, x + w, y + h);
  c.line_to(cr, x, y + h);
  c.line_to(cr, x, y);
}
static void text_at(cairo_t *cr, W *widget, const char *text, double x,
                    double y, int bound, int align) {
  if (!text || !*text || bound <= 0)
    return;
  void *layout = c.layout(widget, text);
  if (!layout)
    return;
  int w, h;
  c.measure(layout, &w, &h);
  if (w > bound) {
    c.set_width(layout, bound * 1024);
    c.ellipsize(layout, 2); // PANGO_ELLIPSIZE_MIDDLE keeps document extensions.
    c.measure(layout, &w, &h);
  }
  c.move_to(cr, align == 0 ? x : align < 0 ? x - w : x - w / 2, y - h / 2);
  c.show_layout(cr, layout);
  c.unref(layout);
}
static void list_icon(cairo_t *cr, int action, double x, double y) {
  c.translate(cr, x, y);
  c.set_line_width(cr, 4);
  if (action == ADD_PEER) {
    c.move_to(cr, -26, 0);
    c.line_to(cr, 26, 0);
    c.move_to(cr, 0, -26);
    c.line_to(cr, 0, 26);
    c.stroke(cr);
  } else if (action == TAB_ROW + TRANSFERS) {
    for (int side = -1; side <= 1; side += 2) {
      c.move_to(cr, -31 * side, -14 * side);
      c.line_to(cr, 31 * side, -14 * side);
      c.line_to(cr, 15 * side, -30 * side);
    }
    c.stroke(cr);
  } else if (action == TAB_ROW + PAIRED || action == DISCONNECT ||
             action == CONNECT_PAIRED) {
    path_box(cr, -30, -29, 40, 54);
    c.move_to(cr, 19, -12);
    c.line_to(cr, 31, -12);
    c.line_to(cr, 31, 29);
    c.line_to(cr, 15, 29);
    c.move_to(cr, -16, 17);
    c.line_to(cr, -5, 17);
    c.stroke(cr);
  } else if (action == TAB_ROW + LOG) {
    c.arc(cr, 0, 0, 29, 3.8, 9.45);
    c.stroke(cr);
    c.move_to(cr, -32, -21);
    c.line_to(cr, -32, -1);
    c.line_to(cr, -12, -1);
    c.move_to(cr, 0, -18);
    c.line_to(cr, 0, 0);
    c.line_to(cr, 13, 9);
    c.stroke(cr);
  } else if (action == PICK) {
    c.move_to(cr, -32, -22);
    c.line_to(cr, -5, -22);
    c.line_to(cr, 2, -14);
    c.line_to(cr, 32, -14);
    c.line_to(cr, 32, 22);
    c.line_to(cr, -32, 22);
    c.line_to(cr, -32, -22);
    c.move_to(cr, -32, -5);
    c.line_to(cr, 32, -5);
    c.stroke(cr);
  } else {
    path_box(cr, -29, -24, 58, 41);
    c.move_to(cr, -37, 26);
    c.line_to(cr, 37, 26);
    c.stroke(cr);
  }
  c.translate(cr, -x, -y);
}
static gboolean paint_control(W *widget, void *event, void *data) {
  (void)event;
  int a = (int)(intptr_t)data;
  GtkAllocation rect;
  g.gtk_widget_get_allocation(widget, &rect);
  cairo_t *cr = g.gdk_cairo_create(g.gtk_widget_get_window(widget));
  if (!cr)
    return 0;
  if (!c.has_window(widget))
    c.translate(cr, rect.x, rect.y);
  double width = rect.width, height = rect.height, mid = height / 2;
  const char *caption = g.gtk_button_get_label((GtkButton *)widget);
  bool pressed = c.state(widget) == 1;
  bool dim = c.state(widget) == 4;
  bool local_action = widget == u.primary || a == EXPORT_SUMMARY ||
                      a == EXPORT_ALLOW || a == EXPORT_REJECT || a == ACCEPT ||
                      a == REJECT || a == CANCEL || a == CLOSE_SHARE;
  bool tab = a >= TAB_ROW && a < TAB_ROW + SECTIONS;
  bool active = tab && (int)u.tab == a - TAB_ROW;
  double bg = pressed && !local_action ? 0.83 : active ? 0.91 : 1;
  c.set_source_rgb(cr, bg, bg, bg);
  path_box(cr, 0, 0, width, height);
  c.fill(cr);
  if (tab) {
    c.set_source_rgb(cr, 0, 0, 0);
    if (active) {
      path_box(cr, 0, 0, 10, height);
      c.fill(cr);
    }
    list_icon(cr, a, 71, mid);
    text_at(cr, widget, caption, 134, mid, width - 148, 0);
  } else if (a == NAV_BACK || a == EXIT) {
    double x = width / 2;
    c.set_source_rgb(cr, 0, 0, 0);
    c.set_line_width(cr, 6);
    if (a == EXIT) {
      c.move_to(cr, x - 20, mid - 20);
      c.line_to(cr, x + 20, mid + 20);
      c.move_to(cr, x + 20, mid - 20);
      c.line_to(cr, x - 20, mid + 20);
    } else {
      c.move_to(cr, x + 11, mid - 24);
      c.line_to(cr, x - 13, mid);
      c.line_to(cr, x + 11, mid + 24);
    }
    c.stroke(cr);
  } else if (local_action) {
    bool black = a == EXPORT_ALLOW || a == ACCEPT || widget == u.primary;
    double left = 12, top = 14, r = 13, right = width - left,
           bottom = height - top;
    c.set_line_width(cr, 3);
    c.move_to(cr, left + r, top);
    c.line_to(cr, right - r, top);
    c.curve_to(cr, right - 4, top, right, top + 4, right, top + r);
    c.line_to(cr, right, bottom - r);
    c.curve_to(cr, right, bottom - 4, right - 4, bottom, right - r, bottom);
    c.line_to(cr, left + r, bottom);
    c.curve_to(cr, left + 4, bottom, left, bottom - 4, left, bottom - r);
    c.line_to(cr, left, top + r);
    c.curve_to(cr, left, top + 4, left + 4, top, left + r, top);
    c.set_source_rgb(cr, 0, 0, 0);
    if (black != pressed) {
      c.fill(cr);
      c.set_source_rgb(cr, 1, 1, 1);
    } else
      c.stroke(cr);
    text_at(cr, widget, caption, width / 2, mid, width - 46, 1);
  } else {
    c.set_source_rgb(cr, 0.68, 0.68, 0.68);
    c.set_line_width(cr, 2);
    c.move_to(cr, 0, height - 1);
    c.line_to(cr, width, height - 1);
    c.stroke(cr);
    double ink = dim ? 0.5 : 0.04;
    c.set_source_rgb(cr, ink, ink, ink);
    bool option = false, check = false;
    if (a == AUTO_RECEIVE || a == OVERLAY) {
      option = true;
      check = a == OVERLAY ? u.overlay_enabled : u.auto_checked;
      caption = a == OVERLAY ? "悬浮按钮" : "自动接收";
      c.set_line_width(cr, 4);
      path_box(cr, width - 81, mid - 28, 60, 56);
      c.stroke(cr);
    }
    bool nearby = a >= NEAR_ROW && a < NEAR_ROW + NEAR;
    bool paired = a >= PEER_ROW && a < PEER_ROW + ROWS;
    bool icon =
        a == ADD_PEER || a == PICK || a == DISCONNECT || a == CONNECT_PAIRED;
    int x = icon ? 117 : a == CHANGE_TARGET ? 0 : a == OVERLAY ? 34 : 14;
    if (icon)
      list_icon(cr, a, 48, mid);
    const char *value = NULL;
    if (a == DISCONNECT || a == CHANGE_TARGET)
      value = u.connected_name;
    if (nearby) {
      struct row *r = &u.nearby[u.near_page * NEAR + a - NEAR_ROW];
      value = !r->enabled    ? "不可用"
              : r->incoming  ? "请求连接"
              : r->automatic ? "在线"
                             : "配对";
    }
    if (paired)
      value = presence(u.peers[a - PEER_ROW].peer);
    struct row *record = NULL;
    if (a >= HISTORY_ROW && a < HISTORY_ROW + HISTORY_ROWS)
      record = &u.history_data[a - HISTORY_ROW];
    if (a >= RECENT_ROW && a < RECENT_ROW + RECENT)
      record = &u.recent[a - RECENT_ROW];
    if (record) {
      int direction = record->incoming ? 1 : -1;
      c.set_line_width(cr, 4);
      c.move_to(cr, 37, mid - 25 * direction);
      c.line_to(cr, 37, mid + 25 * direction);
      c.move_to(cr, 18, mid + 6 * direction);
      c.line_to(cr, 37, mid + 25 * direction);
      c.line_to(cr, 56, mid + 6 * direction);
      c.stroke(cr);
      x = 91;
      value = record->outcome;
    }
    bool file = a >= BOOK_ROW && a < BOOK_ROW + ROWS;
    bool selected = file && u.chosen && u.books[a - BOOK_ROW].id == u.chosen;
    bool folder = file && u.books[a - BOOK_ROW].dir;
    int reserve = (a == DISCONNECT || a == CHANGE_TARGET)
                      ? (int)(width * 0.43)
                      : (value && *value ? 265 : 0);
    text_at(cr, widget, caption, x, mid, width - x - 110 - reserve, 0);
    if (value) {
      c.set_source_rgb(cr, 0.27, 0.27, 0.27);
      text_at(cr, widget, value, width - 101, mid, reserve, -1);
    }
    c.set_source_rgb(cr, ink, ink, ink);
    c.set_line_width(cr, 5);
    if (check || selected) {
      c.move_to(cr, width - 75, mid);
      c.line_to(cr, width - 60, mid + 15);
      c.line_to(cr, width - 28, mid - 18);
      c.stroke(cr);
    } else if (a != FORGET && !option && (!file || folder)) {
      c.move_to(cr, width - 60, mid - 20);
      c.line_to(cr, width - 40, mid);
      c.line_to(cr, width - 60, mid + 20);
      c.stroke(cr);
    }
  }
  c.destroy(cr);
  return 1;
}

// The stock desktop theme renders an almost white trough on this panel.
// Leave progress semantics in GTK and draw a single, unambiguous ink level.
static gboolean progress_draw(W *widget, void *event, void *data) {
  (void)event;
  (void)data;
  GtkAllocation r;
  g.gtk_widget_get_allocation(widget, &r);
  cairo_t *cr = g.gdk_cairo_create(g.gtk_widget_get_window(widget));
  if (!cr)
    return 0;
  if (!c.has_window(widget))
    c.translate(cr, r.x, r.y);
  double mid = r.height / 2.0;
  int w = r.width - 184;
  c.set_source_rgb(cr, 1, 1, 1);
  path_box(cr, 0, 0, r.width, r.height);
  c.fill(cr);
  c.set_source_rgb(cr, 0.73, 0.73, 0.73);
  path_box(cr, 0, mid - 9, w, 18);
  c.fill(cr);
  c.set_source_rgb(cr, 0, 0, 0);
  path_box(cr, 0, mid - 9, w * u.percent / 100.0, 18);
  c.fill(cr);
  char label[20];
  snprintf(label, sizeof label, "%u%%", u.percent);
  text_at(cr, widget, label, r.width - 4, mid, 175, -1);
  c.destroy(cr);
  return 1;
}

// Only the service snapshot and discovery/session transitions repaint this
// area.
static gboolean rail_draw(W *widget, void *event, void *data) {
  (void)event;
  (void)data;
  GtkAllocation rect;
  g.gtk_widget_get_allocation(widget, &rect);
  cairo_t *cr = g.gdk_cairo_create(g.gtk_widget_get_window(widget));
  if (!cr)
    return 0;
  const int w = rect.width - 68;
  c.set_source_rgb(cr, 1, 1, 1);
  path_box(cr, 0, 0, rect.width, rect.height);
  c.fill(cr);
  c.set_source_rgb(cr, 0.1, 0.1, 0.1);
  c.set_line_width(cr, 4);
  c.arc(cr, 49, 60, 11, 0, 6.284);
  if (u.connected || u.online_count)
    c.fill(cr);
  else
    c.stroke(cr);
  char count[40];
  snprintf(count, sizeof count, "%u 台在线", u.online_count);
  const char *state = u.connected                  ? "已连接"
                      : u.connecting               ? "连接中"
                      : u.online_count             ? count
                      : u.scanning && u.scan_begin ? "正在查找"
                                                   : "待命";
  text_at(cr, widget, state, 88, 60, w - 55, 0);
  if (u.capacity && u.free_bytes <= u.capacity) {
    char free_space[64];
    if (u.free_bytes >= 1073741824ULL)
      snprintf(free_space, sizeof free_space, "可用 %.1f GiB",
               u.free_bytes / 1073741824.0);
    else
      snprintf(free_space, sizeof free_space, "可用 %llu MiB",
               u.free_bytes / 1048576ULL);
    c.set_source_rgb(cr, 0.73, 0.73, 0.73);
    path_box(cr, 34, 155, w, 13);
    c.fill(cr);
    c.set_source_rgb(cr, 0.10, 0.10, 0.10);
    path_box(cr, 34, 155, w * (1.0 - (double)u.free_bytes / u.capacity), 13);
    c.fill(cr);
    text_at(cr, widget, free_space, 34, 239, w, 0);
  }
  c.destroy(cr);
  return 1;
}

static gboolean rule_draw(W *widget, void *event, void *data) {
  (void)data;
  (void)event;
  GtkAllocation a;
  g.gtk_widget_get_allocation(widget, &a);
  cairo_t *cr = g.gdk_cairo_create(g.gtk_widget_get_window(widget));
  if (!cr)
    return 0;
  c.set_source_rgb(cr, 0.24, 0.24, 0.24);
  path_box(cr, 0, 0, a.width, a.height);
  c.fill(cr);
  c.destroy(cr);
  return 1;
}
static void rule(W *box) {
  W *bar = g.gtk_drawing_area_new();
  g.set(bar, "height-request", 3, NULL);
  g.g_signal_connect_data(bar, "expose-event", (GCallback)rule_draw, NULL, NULL,
                          0);
  pack(box, bar, 0);
}

static W *panel(W *page, W **heading, const char *text) {
  W *placement = c.align(0.5f, 0.43f, 0, 0);
  W *border = c.event_box();
  W *paper = c.event_box();
  W *body = g.gtk_vbox_new(0, 20);
  g.gtk_widget_set_name(border, "dialog-border");
  g.set(border, "width-request", 1360, NULL);
  g.gtk_container_set_border_width((GtkContainer *)paper, 4);
  g.gtk_container_set_border_width((GtkContainer *)body, 54);
  g.gtk_container_add((GtkContainer *)placement, border);
  g.gtk_container_add((GtkContainer *)border, paper);
  g.gtk_container_add((GtkContainer *)paper, body);
  pack(page, placement, 1);
  *heading = g.gtk_label_new(text);
  g.set(*heading, "xalign", 0.0f, "ellipsize", 3, NULL);
  g.gtk_widget_set_name(*heading, "dialog-title");
  pack(body, *heading, 0);
  rule(body);
  return body;
}
