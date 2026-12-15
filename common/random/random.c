/********************************************************************************************
* Hardware-based random number generation function
*
* It uses getrandom() on Linux, /dev/urandom in other Unix-like OSs, and CNG's BCryptGenRandom 
* function in Windows. No global state is used, so the function is thread-safe.
*********************************************************************************************/ 

#include "random.h"
#include <stdlib.h>
#if defined(WINDOWS)
    #include <windows.h>
    #include <bcrypt.h>
#elif defined(NIX)
    #include <errno.h>
    #include <unistd.h>
    #include <fcntl.h>
    #if defined(__linux__) && defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25))
        #include <sys/random.h>
        #define HAVE_GETRANDOM
    #endif
#endif

#define passed 0 
#define failed 1


int randombytes(unsigned char* random_array, unsigned long long nbytes)
{ // Generation of "nbytes" of random values
    
#if defined(WINDOWS)   
    if (!BCRYPT_SUCCESS(BCryptGenRandom(NULL, random_array, (unsigned long)nbytes, BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
        return failed;
    }

#elif defined(NIX)
    size_t count = 0, n = (size_t)nbytes;

#if defined(HAVE_GETRANDOM)
    while (n > 0) {
        ssize_t r = getrandom(random_array + count, n, 0);
        if (r == -1) {
            if (errno == EINTR) continue;
            return failed;
        }
        count += (size_t)r;
        n -= (size_t)r;
    }
#else
    int fd;
    do {
        fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    } while (fd == -1 && errno == EINTR);
    if (fd == -1) {
        return failed;
    }

    while (n > 0) {
        ssize_t r = read(fd, random_array + count, n);
        if (r == -1) {
            if (errno == EINTR) continue;
            close(fd);
            return failed;
        }
        if (r == 0) {
            close(fd);
            return failed;
        }
        count += (size_t)r;
        n -= (size_t)r;
    }
    close(fd);
#endif
#endif

    return passed;
}