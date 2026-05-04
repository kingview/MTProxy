#include "net/mtproxy-secret-registry.h"

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common/sha256.h"

static void set_error (char *err, int err_size, const char *format, ...) {
  va_list ap;
  if (err == NULL || err_size <= 0) {
    return;
  }
  va_start (ap, format);
  vsnprintf (err, err_size, format, ap);
  va_end (ap);
}

static int hex_value (char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

void mtproxy_secret_registry_init (struct mtproxy_secret_registry *registry) {
  memset (registry, 0, sizeof (*registry));
}

void mtproxy_secret_registry_clear (struct mtproxy_secret_registry *registry) {
  free (registry->secrets);
  mtproxy_secret_registry_init (registry);
}

static int mtproxy_secret_registry_reserve (struct mtproxy_secret_registry *registry, int capacity, char *err, int err_size) {
  struct mtproxy_ext_secret *secrets;
  int next_capacity;
  if (capacity <= registry->capacity) {
    return 0;
  }
  if (capacity > MTPROXY_MAX_EXT_SECRETS) {
    set_error (err, err_size, "too many unique mtproto secrets");
    return -1;
  }

  next_capacity = registry->capacity > 0 ? registry->capacity : 8;
  while (next_capacity < capacity && next_capacity < MTPROXY_MAX_EXT_SECRETS) {
    next_capacity *= 2;
  }
  if (next_capacity > MTPROXY_MAX_EXT_SECRETS) {
    next_capacity = MTPROXY_MAX_EXT_SECRETS;
  }

  secrets = realloc (registry->secrets, sizeof (*registry->secrets) * (size_t) next_capacity);
  if (secrets == NULL) {
    set_error (err, err_size, "failed to allocate mtproto secret registry");
    return -1;
  }
  registry->secrets = secrets;
  registry->capacity = next_capacity;
  return 0;
}

int mtproxy_secret_registry_copy (struct mtproxy_secret_registry *dst, const struct mtproxy_secret_registry *src, char *err, int err_size) {
  mtproxy_secret_registry_init (dst);
  if (src->count == 0) {
    return 0;
  }
  if (mtproxy_secret_registry_reserve (dst, src->count, err, err_size) < 0) {
    return -1;
  }
  memcpy (dst->secrets, src->secrets, sizeof (*dst->secrets) * (size_t) src->count);
  dst->count = src->count;
  return 0;
}

void mtproxy_secret_build_hash (const unsigned char secret[16], char hash[MTPROXY_EXT_SECRET_HASH_SIZE]) {
  unsigned char digest[32];
  char secret_hex[33];
  int i;
  for (i = 0; i < 16; i++) {
    sprintf (secret_hex + i * 2, "%02x", secret[i]);
  }
  secret_hex[32] = 0;

  sha256 ((const unsigned char *) secret_hex, 32, digest);
  memcpy (hash, "sha256:", 7);
  for (i = 0; i < 32; i++) {
    sprintf (hash + 7 + i * 2, "%02x", digest[i]);
  }
  hash[MTPROXY_EXT_SECRET_HASH_SIZE - 1] = 0;
}

int mtproxy_secret_parse_hex (const char *hex, unsigned char secret[16], char *err, int err_size) {
  int i;
  if (strlen (hex) != 32) {
    set_error (err, err_size, "secret must contain exactly 32 hex digits");
    return -1;
  }

  for (i = 0; i < 16; i++) {
    int hi = hex_value (hex[i * 2]);
    int lo = hex_value (hex[i * 2 + 1]);
    if (hi < 0 || lo < 0) {
      set_error (err, err_size, "secret contains non-hex character");
      return -1;
    }
    secret[i] = (unsigned char) ((hi << 4) | lo);
  }

  return 0;
}

int mtproxy_secret_registry_find (const struct mtproxy_secret_registry *registry, const unsigned char secret[16]) {
  int i;
  for (i = 0; i < registry->count; i++) {
    if (!memcmp (registry->secrets[i].secret, secret, 16)) {
      return i;
    }
  }
  return -1;
}

int mtproxy_secret_registry_find_hash (const struct mtproxy_secret_registry *registry, const char hash[MTPROXY_EXT_SECRET_HASH_SIZE]) {
  int i;
  for (i = 0; i < registry->count; i++) {
    if (!strcmp (registry->secrets[i].hash, hash)) {
      return i;
    }
  }
  return -1;
}

int mtproxy_secret_registry_add (struct mtproxy_secret_registry *registry, const unsigned char secret[16], char *err, int err_size) {
  int existing = mtproxy_secret_registry_find (registry, secret);
  if (existing >= 0) {
    return existing;
  }

  if (registry->count >= MTPROXY_MAX_EXT_SECRETS) {
    set_error (err, err_size, "too many unique mtproto secrets");
    return -1;
  }
  if (mtproxy_secret_registry_reserve (registry, registry->count + 1, err, err_size) < 0) {
    return -1;
  }

  memcpy (registry->secrets[registry->count].secret, secret, 16);
  mtproxy_secret_build_hash (secret, registry->secrets[registry->count].hash);
  return registry->count++;
}

static char *trim_line (char *line) {
  char *end;
  while (*line && isspace ((unsigned char) *line)) {
    line++;
  }
  end = line + strlen (line);
  while (end > line && isspace ((unsigned char) end[-1])) {
    *--end = 0;
  }
  return line;
}

int mtproxy_secret_registry_load_file (struct mtproxy_secret_registry *registry, const char *path, char *err, int err_size) {
  FILE *file = fopen (path, "r");
  char line[1024];
  int line_number = 0;
  struct mtproxy_secret_registry parsed;

  if (file == NULL) {
    set_error (err, err_size, "failed to open secrets file '%s': %s", path, strerror (errno));
    return -1;
  }

  mtproxy_secret_registry_init (&parsed);

  while (fgets (line, sizeof (line), file) != NULL) {
    unsigned char secret[16];
    char *value;
    line_number++;
    if (strchr (line, '\n') == NULL && !feof (file)) {
      set_error (err, err_size, "line %d is too long", line_number);
      fclose (file);
      mtproxy_secret_registry_clear (&parsed);
      return -1;
    }

    value = trim_line (line);
    if (*value == 0 || *value == '#') {
      continue;
    }

    if (mtproxy_secret_parse_hex (value, secret, err, err_size) < 0) {
      char parse_err[256];
      snprintf (parse_err, sizeof (parse_err), "%s", err && err_size > 0 ? err : "invalid secret");
      set_error (err, err_size, "line %d: %s", line_number, parse_err);
      fclose (file);
      mtproxy_secret_registry_clear (&parsed);
      return -1;
    }

    if (mtproxy_secret_registry_add (&parsed, secret, err, err_size) < 0) {
      char add_err[256];
      snprintf (add_err, sizeof (add_err), "%s", err && err_size > 0 ? err : "invalid secret");
      set_error (err, err_size, "line %d: %s", line_number, add_err);
      fclose (file);
      mtproxy_secret_registry_clear (&parsed);
      return -1;
    }
  }

  if (ferror (file)) {
    set_error (err, err_size, "failed to read secrets file '%s': %s", path, strerror (errno));
    fclose (file);
    mtproxy_secret_registry_clear (&parsed);
    return -1;
  }

  fclose (file);
  mtproxy_secret_registry_clear (registry);
  *registry = parsed;
  return 0;
}
