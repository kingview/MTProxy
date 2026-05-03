#pragma once

#define MTPROXY_MAX_EXT_SECRETS 256
#define MTPROXY_EXT_SECRET_HASH_SIZE 72

struct mtproxy_ext_secret {
  unsigned char secret[16];
  char hash[MTPROXY_EXT_SECRET_HASH_SIZE];
};

struct mtproxy_secret_registry {
  int count;
  int capacity;
  struct mtproxy_ext_secret *secrets;
};

void mtproxy_secret_registry_init (struct mtproxy_secret_registry *registry);
void mtproxy_secret_registry_clear (struct mtproxy_secret_registry *registry);
int mtproxy_secret_registry_copy (struct mtproxy_secret_registry *dst, const struct mtproxy_secret_registry *src, char *err, int err_size);
int mtproxy_secret_registry_add (struct mtproxy_secret_registry *registry, const unsigned char secret[16], char *err, int err_size);
int mtproxy_secret_registry_load_file (struct mtproxy_secret_registry *registry, const char *path, char *err, int err_size);
int mtproxy_secret_registry_find (const struct mtproxy_secret_registry *registry, const unsigned char secret[16]);
int mtproxy_secret_registry_find_hash (const struct mtproxy_secret_registry *registry, const char hash[MTPROXY_EXT_SECRET_HASH_SIZE]);
int mtproxy_secret_parse_hex (const char *hex, unsigned char secret[16], char *err, int err_size);
void mtproxy_secret_build_hash (const unsigned char secret[16], char hash[MTPROXY_EXT_SECRET_HASH_SIZE]);
