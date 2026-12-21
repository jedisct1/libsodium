#ifndef _ERRNO_H
#define _ERRNO_H

#ifdef __cplusplus
extern "C" {
#endif

#ifdef __wasip3__
int *__errno_location(void);
# define errno (*__errno_location())
#else
extern int errno;
#endif

#ifdef __cplusplus
}
#endif

/* These values must match the ones from the WASI libc */
#define EAGAIN    6
#define EBADMSG   9
#define EEXIST    20
#define EFBIG     22
#define EINTR     27
#define EINVAL    28
#define EIO       29
#define ENOENT    44
#define ENOMEM    48
#define ENOSYS    52
#define ENOTSUP   58
#define ENXIO     60
#define EOVERFLOW 61
#define EPERM     63
#define ERANGE    68

#endif
