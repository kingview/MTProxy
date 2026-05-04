#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "net/mtproxy-secret-registry.h"

static char temp_path[] = "/tmp/mtproxy-secrets-test-XXXXXX";

static char *write_temp_file (const char *content) {
  int fd = mkstemp (temp_path);
  assert (fd >= 0);
  size_t len = strlen (content);
  assert (write (fd, content, len) == (ssize_t) len);
  assert (close (fd) == 0);
  return temp_path;
}

static void reset_temp_path (void) {
  strcpy (temp_path, "/tmp/mtproxy-secrets-test-XXXXXX");
}

static void test_loads_plain_text_file_with_dedupe_and_hashes (void) {
  char err[256];
  struct mtproxy_secret_registry registry;
  mtproxy_secret_registry_init (&registry);

  char *path = write_temp_file (
    "# comments and blank lines are ignored\n"
    "\n"
    "00112233445566778899AABBCCDDEEFF\n"
    "00112233445566778899aabbccddeeff\n"
    "fb2c42af206111954f858dfc8a17ae2a\n"
  );

  assert (mtproxy_secret_registry_load_file (&registry, path, err, sizeof (err)) == 0);
  assert (registry.count == 2);
  assert (!strcmp (registry.secrets[0].hash, "sha256:5947d7c33d783f94b3b4c1a96ebc8991ed28f1b069b71e03376cba8caa98a720"));
  assert (!strcmp (registry.secrets[1].hash, "sha256:ef8798c22bf9d1b057c9426a801a20bc6702afcdde59ee30e12431a8c3bcbae9"));

  unlink (path);
  reset_temp_path ();
}

static void test_rejects_malformed_secret_lines (void) {
  char err[256];
  struct mtproxy_secret_registry registry;
  mtproxy_secret_registry_init (&registry);

  char *path = write_temp_file ("00112233445566778899aabbccddeefg\n");

  assert (mtproxy_secret_registry_load_file (&registry, path, err, sizeof (err)) < 0);
  assert (registry.count == 0);
  assert (strstr (err, "line 1") != NULL);

  unlink (path);
  reset_temp_path ();
}

static void test_rejects_more_than_256_unique_secrets (void) {
  char err[256];
  char content[9000];
  int pos = 0;
  int i;
  struct mtproxy_secret_registry registry;
  mtproxy_secret_registry_init (&registry);

  for (i = 0; i < 257; i++) {
    pos += snprintf (content + pos, sizeof (content) - (size_t) pos, "000000000000000000000000%08x\n", i);
  }
  assert (pos < (int) sizeof (content));

  char *path = write_temp_file (content);

  assert (mtproxy_secret_registry_load_file (&registry, path, err, sizeof (err)) < 0);
  assert (registry.count == 0);
  assert (strstr (err, "too many") != NULL);

  unlink (path);
  reset_temp_path ();
}

static void test_failed_load_keeps_existing_registry (void) {
  char err[256];
  struct mtproxy_secret_registry registry;
  mtproxy_secret_registry_init (&registry);

  char *path = write_temp_file ("00112233445566778899aabbccddeeff\n");
  assert (mtproxy_secret_registry_load_file (&registry, path, err, sizeof (err)) == 0);
  unlink (path);
  reset_temp_path ();

  path = write_temp_file ("not-a-secret\n");
  assert (mtproxy_secret_registry_load_file (&registry, path, err, sizeof (err)) < 0);
  assert (registry.count == 1);
  assert (!strcmp (registry.secrets[0].hash, "sha256:5947d7c33d783f94b3b4c1a96ebc8991ed28f1b069b71e03376cba8caa98a720"));

  mtproxy_secret_registry_clear (&registry);
  unlink (path);
  reset_temp_path ();
}

int main (void) {
  test_loads_plain_text_file_with_dedupe_and_hashes ();
  test_rejects_malformed_secret_lines ();
  test_rejects_more_than_256_unique_secrets ();
  test_failed_load_keeps_existing_registry ();
  return 0;
}
