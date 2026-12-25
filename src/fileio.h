/*
 * rarkit - 64-bit file positions on each host (internal).
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef RARKIT_FILEIO_H
#define RARKIT_FILEIO_H

#include <stdio.h>

#if defined(_WIN32)
#  define rk_fseek(fp, off, wh) _fseeki64((fp), (long long)(off), (wh))
#  define rk_ftell(fp)          ((long long)_ftelli64(fp))
#elif defined(__unix__) || defined(__APPLE__)
#  include <sys/types.h>
#  define rk_fseek(fp, off, wh) fseeko((fp), (off_t)(off), (wh))
#  define rk_ftell(fp)          ((long long)ftello(fp))
#else
   /* Hosts without large file support: archives up to 2 GB. */
#  define rk_fseek(fp, off, wh) fseek((fp), (long)(off), (wh))
#  define rk_ftell(fp)          ((long long)ftell(fp))
#endif

#endif
