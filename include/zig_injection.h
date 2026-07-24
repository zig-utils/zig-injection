/*
 * zig-injection — allocation-free SQL injection and XSS detection.
 *
 * A C ABI over the libinjection SQLi and XSS detectors. Every function is
 * thread-safe and never allocates or retains the input.
 */
#ifndef ZIG_INJECTION_H
#define ZIG_INJECTION_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ABI version: 0x00_MM_mm_pp. */
#define ZIG_INJECTION_ABI_VERSION 0x00010000u

/* Returns the compiled ABI version. */
unsigned int zig_injection_abi_version(void);

/*
 * Returns 1 when input[0..len] is SQL injection, 0 otherwise.
 *
 * When fingerprint_out is non-NULL and fingerprint_cap > 0, the matched
 * libinjection fingerprint is written NUL-terminated (truncated to fit).
 * When fingerprint_len is non-NULL it receives the untruncated length.
 */
int zig_injection_is_sqli(const unsigned char *input, size_t len,
                          unsigned char *fingerprint_out, size_t fingerprint_cap,
                          size_t *fingerprint_len);

/* Returns 1 when input[0..len] contains cross-site scripting, 0 otherwise. */
int zig_injection_is_xss(const unsigned char *input, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* ZIG_INJECTION_H */
