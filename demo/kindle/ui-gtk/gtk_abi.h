/* The Phase 0 table uses only opaque types. Extra accessors are checked on every launch. */
#pragma once
#include <dlfcn.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
typedef struct _GtkWidget GtkWidget;
typedef struct _GtkWindow GtkWindow;
typedef struct _GtkBox GtkBox;
typedef struct _GtkButton GtkButton;
typedef struct _GtkContainer GtkContainer;
typedef struct _GtkEditable GtkEditable;
typedef struct _GtkEntry GtkEntry;
typedef struct _GtkNotebook GtkNotebook;
typedef struct _GtkTable GtkTable;
typedef struct _GtkTextView GtkTextView;
typedef struct _GtkTextBuffer GtkTextBuffer;
typedef struct _GtkProgressBar GtkProgressBar;
typedef struct _GdkDisplay GdkDisplay;
typedef struct _GdkWindow GdkWindow;
typedef struct _cairo cairo_t;
typedef struct { int x,y,width,height; } GtkAllocation;
typedef struct _GIOChannel GIOChannel;
typedef struct _GClosure GClosure;
typedef int gboolean;
typedef unsigned int guint;
typedef unsigned long gulong;
typedef void (*GCallback)(void);
typedef gboolean (*GSourceFunc)(void *);
typedef gboolean (*GIOFunc)(GIOChannel *, int, void *);
typedef void (*GClosureNotify)(void *, GClosure *);

enum { GTK_WINDOW_TOPLEVEL = 0, G_IO_IN = 1, G_IO_ERR = 8, G_IO_HUP = 16,
       G_IO_NVAL = 32 };

#define GLIB_FUNCTIONS(X) \
    X(GIOChannel *, g_io_channel_unix_new, (int)) \
    X(void, g_io_channel_unref, (GIOChannel *)) \
    X(guint, g_io_add_watch, (GIOChannel *, int, GIOFunc, void *)) \
    X(guint, g_idle_add, (GSourceFunc, void *)) \
    X(guint, g_timeout_add, (guint, GSourceFunc, void *)) \
    X(gboolean, g_source_remove, (guint))

#define GOBJECT_FUNCTIONS(X) \
    X(gulong, g_signal_connect_data, (void *, const char *, GCallback, void *, GClosureNotify, int))

#define GDK_FUNCTIONS(X) \
    X(cairo_t *, gdk_cairo_create, (GdkWindow *)) \
    X(gboolean, gdk_event_get_coords, (void *, double *, double *)) \
    X(GdkDisplay *, gdk_display_get_default, (void)) \
    X(const char *, gdk_display_get_name, (GdkDisplay *))

#define GTK_FUNCTIONS(X) \
    X(gboolean, gtk_init_check, (int *, char ***)) \
    X(GtkWidget *, gtk_window_new, (int)) \
    X(void, gtk_window_set_title, (GtkWindow *, const char *)) \
    X(void, gtk_window_set_default_size, (GtkWindow *, int, int)) \
    X(GtkWidget *, gtk_vbox_new, (gboolean, int)) \
    X(void, gtk_box_pack_start, (GtkBox *, GtkWidget *, gboolean, gboolean, guint)) \
    X(void, gtk_container_add, (GtkContainer *, GtkWidget *)) \
    X(void, gtk_container_set_border_width, (GtkContainer *, guint)) \
    X(GtkWidget *, gtk_notebook_new, (void)) \
    X(int, gtk_notebook_append_page, (GtkNotebook *, GtkWidget *, GtkWidget *)) \
    X(GtkWidget *, gtk_label_new, (const char *)) \
    X(GtkWidget *, gtk_table_new, (guint, guint, gboolean)) \
    X(void, gtk_table_attach_defaults, (GtkTable *, GtkWidget *, guint, guint, guint, guint)) \
    X(GtkWidget *, gtk_entry_new, (void)) \
    X(void, gtk_entry_set_max_length, (GtkEntry *, int)) \
    X(void, gtk_entry_set_text, (GtkEntry *, const char *)) \
    X(int, gtk_editable_get_position, (GtkEditable *)) \
    X(void, gtk_editable_set_position, (GtkEditable *, int)) \
    X(gboolean, gtk_editable_get_selection_bounds, (GtkEditable *, int *, int *)) \
    X(void, gtk_editable_delete_text, (GtkEditable *, int, int)) \
    X(void, gtk_editable_insert_text, (GtkEditable *, const char *, int, int *)) \
    X(GtkWidget *, gtk_text_view_new, (void)) \
    X(GtkTextBuffer *, gtk_text_view_get_buffer, (GtkTextView *)) \
    X(void, gtk_text_buffer_set_text, (GtkTextBuffer *, const char *, int)) \
    X(GtkWidget *, gtk_progress_bar_new, (void)) \
    X(void, gtk_progress_bar_set_fraction, (GtkProgressBar *, double)) \
    X(GtkWidget *, gtk_button_new_with_label, (const char *)) \
    X(const char *, gtk_button_get_label, (GtkButton *)) \
    X(GtkWidget *, gtk_drawing_area_new, (void)) \
    X(GdkWindow *, gtk_widget_get_window, (GtkWidget *)) \
    X(void, gtk_widget_get_allocation, (GtkWidget *, GtkAllocation *)) \
    X(void, gtk_widget_show, (GtkWidget *)) \
    X(void, gtk_widget_hide, (GtkWidget *)) \
    X(void, gtk_widget_add_events, (GtkWidget *, int)) \
    X(void, gtk_widget_set_name, (GtkWidget *, const char *)) \
    X(void, gtk_rc_parse_string, (const char *)) \
    X(void, gtk_widget_show_all, (GtkWidget *)) \
    X(void, gtk_widget_queue_draw_area, (GtkWidget *, int, int, int, int)) \
    X(void, gtk_widget_destroy, (GtkWidget *)) \
    X(void, gtk_main, (void)) \
    X(void, gtk_main_quit, (void))

struct gtk_api {
    void (*set)(void *, const char *, ...);
    const char *(*text)(GtkEntry *);
    void (*focus)(GtkWidget *);
    void (*present)(GtkWindow *);
#define DECLARE(result, name, arguments) result (*name) arguments;
    GLIB_FUNCTIONS(DECLARE)
    GOBJECT_FUNCTIONS(DECLARE)
    GDK_FUNCTIONS(DECLARE)
    GTK_FUNCTIONS(DECLARE)
#undef DECLARE
};

static void *load_library(const char *path)
{
    void *library = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (library == NULL) {
        fprintf(stderr, "LIB_MISSING:%s error=\"%s\"\n", path, dlerror());
    }
    return library;
}

static bool load_symbol(void *library, const char *name, void *function_pointer)
{
    if (library != NULL) {
        dlerror();
        void *address = dlsym(library, name);
        if (dlerror() == NULL && address != NULL) {
            memcpy(function_pointer, &address, sizeof(address));

            return true;
        }
    }
    printf("SYM_MISSING:%s\n", name);
    return false;
}

static bool resolve_api(struct gtk_api *api, void *glib, void *gobject, void *gdk, void *gtk)
{
    bool loaded = true;
#define LOAD(name, library) \
    _Static_assert(sizeof(api->name) == sizeof(void *), "dlsym pointer size"); \
    loaded = load_symbol(library, #name, &api->name) && loaded;
#define LOAD_GLIB(result, name, arguments) LOAD(name, glib)
#define LOAD_GOBJECT(result, name, arguments) LOAD(name, gobject)
#define LOAD_GDK(result, name, arguments) LOAD(name, gdk)
#define LOAD_GTK(result, name, arguments) LOAD(name, gtk)
    GLIB_FUNCTIONS(LOAD_GLIB)
    GOBJECT_FUNCTIONS(LOAD_GOBJECT)
    GDK_FUNCTIONS(LOAD_GDK)
    GTK_FUNCTIONS(LOAD_GTK)
#undef LOAD_GTK
#undef LOAD_GDK
#undef LOAD_GOBJECT
#undef LOAD_GLIB
#undef LOAD
    loaded = load_symbol(gobject, "g_object_set", &api->set) && loaded;
    loaded = load_symbol(gtk, "gtk_entry_get_text", &api->text) && loaded;
    loaded = load_symbol(gtk, "gtk_widget_grab_focus", &api->focus) && loaded;
    loaded = load_symbol(gtk, "gtk_window_present", &api->present) && loaded;
    return loaded;
}
