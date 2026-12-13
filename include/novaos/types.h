#ifndef NOVAOS_TYPES_H
#define NOVAOS_TYPES_H

#include <stdint.h>
#include <stddef.h>

typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long long u64;
typedef signed short       i16;
typedef signed int         i32;
typedef signed long long   i64;
typedef unsigned long      usize;
#ifndef __cplusplus
#ifndef bool
typedef unsigned char      bool;
#define true  1
#define false 0
#endif
#endif

#ifndef NULL
#define NULL ((void *)0)
#endif

#define NOVA_OK      0
#define NOVA_ERR    -1
#define NOVA_ENOMEM -2
#define NOVA_ENOENT -3
#define NOVA_EINVAL -4

#endif
