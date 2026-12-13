#pragma once
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define LIMIT 32768
#define AGENT "/pdata/.peer-transfer-demo/peer-demo-kindle"
typedef unsigned long long Number;
typedef struct {
  char data[LIMIT + 1];
  struct {
    char *key, *value;
    bool quoted;
  } fields[20];
  unsigned count;
} Packet;

static void clear_private(void *ptr, size_t length) {
  volatile char *p = ptr;
  while (length--)
    *p++ = 0;
}

// Agent uses compact serde_json. Its only Unicode escapes are ASCII controls.
static char *take_string(char **pos) {
  char *p = *pos;
  if (*p != '"')
    return NULL;
  char *start = ++p, *out = start;
  while (*p && *p != '"') {
    unsigned char c = *p++;
    if (c < 32)
      return NULL;
    if (c == '\\') {
      c = *p++;
      if (!c)
        return NULL;
      if (c == 'u') {
        unsigned value = 0;
        for (int i = 0; i < 4; i++) {
          const char *digits = "0123456789abcdef";
          if (!*p)
            return NULL;
          const char *at = strchr(digits, *p++);
          if (!at)
            return NULL;
          value = value * 16 + (unsigned)(at - digits);
        }
        if (!value || value >= 128)
          return NULL;
        c = (unsigned char)value;
      } else {
        const char *keys = "nrtbf\"\\/";
        const char *at = strchr(keys, c);
        if (!at)
          return NULL;
        c = " \r\t\b\f\"\\/"[at - keys];
        if (at == keys)
          c = '\n';
      }
    }
    *out++ = (char)c;
  }
  if (*p != '"')
    return NULL;
  *out = 0;
  *pos = p + 1;
  return start;
}
static bool parse(Packet *msg, size_t length) {
  if (length == 0 || length > LIMIT || memchr(msg->data, 0, length))
    return false;
  msg->data[length] = 0;
  char *p = msg->data;
  msg->count = 0;
  if (*p++ != '{')
    return false;
  while (msg->count < 20) {
    char *key = take_string(&p);
    if (!key || *p++ != ':')
      return false;
    for (unsigned i = 0; i < msg->count; i++)
      if (!strcmp(key, msg->fields[i].key))
        return false;
    bool quoted = *p == '"';
    char *value;
    char end;
    if (quoted) {
      value = take_string(&p);
      if (!value || !*p)
        return false;
      end = *p++;
    } else {
      value = p;
      while (*p && *p != ',' && *p != '}')
        p++;
      if (!*p || value == p)
        return false;
      end = *p;
      *p++ = 0;
      if (strcmp(value, "true") && strcmp(value, "false") &&
          strcmp(value, "null")) {
        const char *number = value + (*value == '-');
        if (!*number || number[strspn(number, "0123456789")])
          return false;
      }
    }
    msg->fields[msg->count].quoted = quoted;
    msg->fields[msg->count].key = key;
    msg->fields[msg->count++].value = value;
    if (end == '}')
      return !*p;
    if (end != ',')
      return false;
  }
  return false;
}
static const char *field(const Packet *p, const char *name, bool quoted) {
  for (unsigned i = 0; i < p->count; i++)
    if (p->fields[i].quoted == quoted && !strcmp(name, p->fields[i].key))
      return p->fields[i].value;
  return "";
}
#define STR(p, k) field((p), (k), true)
#define RAW(p, k) field((p), (k), false)
#define YES(p, k) (!strcmp(RAW(p, k), "true"))
static Number number(const Packet *p, const char *name) {
  const char *s = RAW(p, name);
  if (*s < '0' || *s > '9')
    return 0;
  errno = 0;
  Number n = strtoull(s, NULL, 10);
  return errno ? 0 : n;
}
static bool escape(const char *s, char *out, size_t cap) {
  size_t used = 0;
  for (; *s; s++) {
    unsigned char c = *s;
    if (used + 7 >= cap)
      return false;
    if (c < 32)
      used += (size_t)snprintf(out + used, 7, "\\u%04x", c);
    else {
      if (c == '"' || c == '\\')
        out[used++] = '\\';
      out[used++] = (char)c;
    }
  }
  out[used] = 0;
  return true;
}
static int channel = -1;
static Number generation, sequence;
static bool post(const char *op, const char *extra) {
  char data[LIMIT + 1];
  int n = snprintf(data, sizeof(data),
                   "{\"v\":1,\"gen\":%llu,\"id\":%llu,\"op\":\"%s\"%s}",
                   generation, ++sequence, op, extra);
  bool sent = n > 0 && n <= LIMIT &&
              send(channel, data, (size_t)n, MSG_NOSIGNAL | MSG_DONTWAIT) == n;
  clear_private(data, sizeof(data));
  return sent;
}
static int receive_packet(Packet *p) {
  ssize_t n = recv(channel, p->data, LIMIT, MSG_DONTWAIT | MSG_TRUNC);
  if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
    return 0;
  if (n <= 0 || !parse(p, (size_t)n) || strcmp(RAW(p, "v"), "1") ||
      !*STR(p, "event") || !*RAW(p, "gen") || RAW(p, "gen")[0] < '0' ||
      RAW(p, "gen")[0] > '9')
    return -1;
  return 1;
}
