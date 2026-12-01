// SPDX-License-Identifier: BSD-3-Clause
#ifndef LIBSSH2_PROXY_H
#define LIBSSH2_PROXY_H

#include <stddef.h>

#ifdef _WIN32
#  ifdef LIBSSH2_EXPORTS
#    define LIBSSH2_PROXY_API __declspec(dllexport)
#  else
#    define LIBSSH2_PROXY_API __declspec(dllimport)
#  endif
#else
#  define LIBSSH2_PROXY_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

enum libssh2_proxy_status {
    LIBSSH2_PROXY_STOPPED = 0,
    LIBSSH2_PROXY_STARTING = 1,
    LIBSSH2_PROXY_RUNNING = 2,
    LIBSSH2_PROXY_ERROR = 3,
    LIBSSH2_PROXY_STOPPING = 4
};

/* Starts one endpoint worker. config_path is copied before this call returns.
 * Returns 0 on accepted start, negative on invalid state/arguments.
 */
LIBSSH2_PROXY_API int libssh2_proxy_start(const char* config_path);

/* Stops the endpoint worker and waits for owned resources to be released.
 * Safe to call more than once.
 */
LIBSSH2_PROXY_API void libssh2_proxy_stop(void);

/* Returns enum libssh2_proxy_status. */
LIBSSH2_PROXY_API int libssh2_proxy_get_status(void);

/* Copies the most recent non-secret error message into buffer.
 * Returns required bytes including the trailing NUL, or 0 if no error.
 */
LIBSSH2_PROXY_API size_t libssh2_proxy_last_error(char* buffer,
                                                  size_t buffer_size);

#ifdef __cplusplus
}
#endif

#endif
