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

}

__attribute__((destructor)) static void unloaded(void)
{
    extern void mock_ace_check_cleanup(void);
    mock_ace_check_cleanup();
    mock_ace_mark("unloaded\n");
}
