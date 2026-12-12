#ifndef KINDLE_IPC_H
#define KINDLE_IPC_H

#include "ace_runtime.h"

enum ace_ipc_failure {
    ACE_IPC_UNSUPPORTED = 1,
    ACE_IPC_PERMISSION = 2,
    ACE_IPC_UNAVAILABLE = 3,
    ACE_IPC_OVERFLOW = 4,
    ACE_IPC_PLATFORM = 5,
};

typedef enum ace_ipc_failure (*ace_ipc_open_fn)(struct ace_runtime *, void *);
typedef void (*ace_ipc_close_fn)(struct ace_runtime *, void *);

int ace_ipc_run(int fd, ace_ipc_open_fn, ace_ipc_close_fn, void *);

#endif
