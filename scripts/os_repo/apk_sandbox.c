/* Tenon APK verifier. Fixed static executable, Landlock read-only job input,
 * write-only output subtree and a seccomp allowlist (no networking or mounts).
 * Requires Landlock ABI >=3. No "unconfined" fallback.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/landlock.h>
#include <seccomp.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>
#define APK "/usr/local/libexec/tenon-apk.static"
static void fail(void){_exit(126);}
static void lim(int k,rlim_t n){struct rlimit r={n,n};if(setrlimit(k,&r))fail();}
static void grant(int fd,const char *path,uint64_t mask){
 struct landlock_path_beneath_attr a={.allowed_access=mask,.parent_fd=open(path,O_PATH|O_CLOEXEC|O_NOFOLLOW)};
 if(a.parent_fd<0 || syscall(SYS_landlock_add_rule,fd,LANDLOCK_RULE_PATH_BENEATH,&a,0))fail();
 close(a.parent_fd);
}
int main(int argc,char **argv){
 if(argc<5 || syscall(SYS_landlock_create_ruleset,NULL,0,LANDLOCK_CREATE_RULESET_VERSION)<3)fail();
 uint64_t ro=LANDLOCK_ACCESS_FS_READ_FILE|LANDLOCK_ACCESS_FS_READ_DIR;
 uint64_t rw=LANDLOCK_ACCESS_FS_WRITE_FILE|LANDLOCK_ACCESS_FS_TRUNCATE|LANDLOCK_ACCESS_FS_MAKE_REG|LANDLOCK_ACCESS_FS_REMOVE_FILE;
 struct landlock_ruleset_attr a={.handled_access_fs=(LANDLOCK_ACCESS_FS_TRUNCATE<<1)-1};
 int fd=syscall(SYS_landlock_create_ruleset,&a,sizeof a,0);
 if(fd<0 || prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))fail();
 grant(fd,argv[1],ro);grant(fd,argv[2],ro|rw);grant(fd,APK,LANDLOCK_ACCESS_FS_EXECUTE|LANDLOCK_ACCESS_FS_READ_FILE);
 grant(fd,"/dev/null",LANDLOCK_ACCESS_FS_READ_FILE|LANDLOCK_ACCESS_FS_WRITE_FILE);
 if(syscall(SYS_landlock_restrict_self,fd,0))fail();close(fd);
 lim(RLIMIT_CPU,20);lim(RLIMIT_AS,512UL<<20);lim(RLIMIT_FSIZE,512UL<<20);lim(RLIMIT_NOFILE,64);lim(RLIMIT_CORE,0);
 scmp_filter_ctx ctx=seccomp_init(SCMP_ACT_ERRNO(EPERM));if(!ctx)fail();
 const char *ok[]={"read","write","close","lseek","pread64","pwrite64","readv","writev","fstat","stat","statx","lstat","newfstatat","fstatat64","faccessat","faccessat2","access","fcntl","fcntl64","getdents","getdents64","readlink","readlinkat","chdir","fchdir","getcwd","brk","mmap","mmap2","mremap","munmap","mprotect","madvise","arch_prctl","set_tid_address","set_robust_list","rseq","rt_sigaction","rt_sigprocmask","rt_sigreturn","sigaltstack","getpid","gettid","getppid","getuid","getgid","geteuid","getegid","getgroups","clock_gettime","gettimeofday","time","getrandom","uname","sysinfo","sched_getaffinity","getrlimit","prlimit64","ioctl","futex","futex_time64","dup","dup2","dup3","execve","exit","exit_group","fchmod","fchmodat","ftruncate","fsync","fdatasync","rename","renameat","renameat2","unlink","unlinkat","utimensat","umask","flock","close_range","getxattr","lgetxattr","listxattr","llistxattr","fgetxattr","flistxattr"};
 for(size_t i=0;i<sizeof(ok)/sizeof(ok[0]);i++){int n=seccomp_syscall_resolve_name(ok[i]);if(n>=0&&seccomp_rule_add(ctx,SCMP_ACT_ALLOW,n,0)<0)fail();}
 /* Keep linkat denied. apk-tools otherwise picks O_TMPFILE on overlayfs and
  * tries to link the anonymous file via /proc/self/fd. Its supported exclusive
  * named-temp fallback remains confined to the job's output directory. */
 const char *opens[]={"open","openat"};
 for(int j=0;j<2;j++){int nr=seccomp_syscall_resolve_name(opens[j]);if(nr>=0&&seccomp_rule_add(ctx,SCMP_ACT_ALLOW,nr,1,SCMP_CMP(j?2:1,SCMP_CMP_MASKED_EQ,(O_TMPFILE & ~O_DIRECTORY),0))<0)fail();}
 if(seccomp_load(ctx))fail();argv[3]=(char*)APK;execv(APK,&argv[3]);fail();
}
