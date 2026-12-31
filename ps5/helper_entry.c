/* Entry of ps4-fpkg-helper as a payload (-Wl,--wrap=main): elfldr starts it with its output going
 * back to the dumper that sent it. Only the names entry.c also takes care of. */
#include <pthread.h>
#include <sys/syscall.h>
#include <unistd.h>

#define PROC_NAME "ps4-fpkg-helper.elf"

extern int __real_main(int argc, char **argv);

void __wrap_pthread_set_name_np(pthread_t thread, const char *name) {
    (void)name;
    if (pthread_equal(thread, pthread_self())) syscall(SYS_thr_set_name, -1L, PROC_NAME);
}

int __wrap_main(int argc, char **argv) {
    syscall(SYS_thr_set_name, -1L, PROC_NAME);
    return __real_main(argc > 0 ? 1 : 0, argv); /* its arguments come from a file */
}
