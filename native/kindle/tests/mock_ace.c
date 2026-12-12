#include <stdio.h>
#include <stdlib.h>

void mock_ace_mark(const char *event)
{
    const char *path = getenv("MOCK_ACE_MARKER");
    if (path != NULL) {
        FILE *file = fopen(path, "a");
        if (file == NULL)
            abort();
        fputs(event, file);
        if (fclose(file) != 0)
            abort();
    }
}

#ifdef MOCK_ACE_DEPENDENCY
extern void mock_dependency_anchor(void);
#endif

__attribute__((constructor)) static void loaded(void)
{
#ifdef MOCK_ACE_DEPENDENCY
    mock_dependency_anchor();
#endif
    mock_ace_mark("loaded\n");
#ifdef MOCK_ACE_NOISE
    puts("constructor noise");
#endif
}

__attribute__((destructor)) static void unloaded(void)
{
#ifdef MOCK_ACE_ACTIVE
    extern void mock_ace_check_cleanup(void);
    mock_ace_check_cleanup();
#endif
    mock_ace_mark("unloaded\n");
#ifdef MOCK_ACE_NOISE
    puts("destructor noise");
#endif
#ifdef MOCK_ACE_SESSION
    extern void mock_session_wait_for_json(void);
    mock_session_wait_for_json();
#endif
}

#ifndef MOCK_ACE_ACTIVE
#define TRAP(name) void name(void) { abort(); }

#ifndef MOCK_ACE_SESSION
TRAP(aceBT_getRadioState)
TRAP(aceBT_openSession)
TRAP(aceBT_closeSession)
#endif
TRAP(aceBT_bleRegister)
TRAP(aceBT_bleDeRegister)
TRAP(aceBT_RegisterBeaconClient)
TRAP(aceBT_deregisterBeaconClient)
TRAP(aceBT_startBeaconScanWithDefaultParams)
TRAP(aceBT_stopBeaconScan)
TRAP(aceBT_bleRegisterGattClient)
TRAP(aceBT_bleDeRegisterGattClient)
#if defined(MOCK_ACE_WITHOUT_CONNECT)
TRAP(aceBT_bleConnect)
#elif defined(MOCK_ACE_DATA_SYMBOL)
int aceBt_bleConnect = 1;
#else
TRAP(aceBt_bleConnect)
#endif
TRAP(aceBT_bleDisconnect)
TRAP(aceBT_bleRequestMtu)
TRAP(aceBT_getMtu)
TRAP(aceBT_bleDiscoverPrimaryServicesByUuid)
TRAP(aceBT_bleGetServiceByUuid)
TRAP(aceBT_bleCloneGattService)
TRAP(aceBT_bleCleanupGattService)
TRAP(aceBT_bleSetNotification)
#if defined(MOCK_ACE_WRITE_DATA_SYMBOL)
int aceBT_bleWriteCharacteristics = 1;
#elif !defined(MOCK_ACE_WITHOUT_WRITE)
TRAP(aceBT_bleWriteCharacteristics)
#endif
#endif
