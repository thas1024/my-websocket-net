#include <windows.h>
#include <pthread.h>
#include <stdio.h>
#define N 128
static pthread_rwlock_t locks[N];
static volatile LONG arrived[N], failures;
static DWORD WINAPI worker(void *unused) {
  (void)unused;
  for (int i=0;i<N;i++) {
    InterlockedIncrement(&arrived[i]);
    while(InterlockedCompareExchange(&arrived[i],0,0)<6) SwitchToThread();
    int code=pthread_rwlock_rdlock(&locks[i]);
    if(code) { InterlockedIncrement(&failures); }
    else if(pthread_rwlock_unlock(&locks[i])) InterlockedIncrement(&failures);
  }
  return 0;
}
int main(void) {
  HANDLE threads[6];
  for(int i=0;i<N;i++) locks[i]=PTHREAD_RWLOCK_INITIALIZER;
  for(int i=0;i<6;i++) threads[i]=CreateThread(NULL,0,worker,NULL,0,NULL);
  if(WaitForMultipleObjects(6,threads,TRUE,10000)!=WAIT_OBJECT_0) return 2;
  for(int i=0;i<6;i++)CloseHandle(threads[i]);
  for(int i=0;i<N;i++) if(pthread_rwlock_destroy(&locks[i])) InterlockedIncrement(&failures);
  printf("parallel_static_rwlock_failures=%ld\n",failures);
  return failures?1:0;
}
