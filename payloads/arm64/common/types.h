#pragma once

#include <inttypes.h>
#include <stddef.h>

typedef long unsigned int uint64_t;
typedef unsigned int uint32_t;
typedef unsigned char uint8_t;
#if !defined(__STDC_VERSION__) || __STDC_VERSION__ < 202311L
typedef uint8_t bool;
#define true (1)
#define false (0)
#endif
typedef uint64_t size_t;
typedef uint64_t uint;
typedef uint64_t status_t;
typedef uint64_t vaddr_t;
typedef uint64_t paddr_t;
typedef uint64_t pte_t;