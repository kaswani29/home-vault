// macOS read-only status fast path. All other commands exec the original launcher.
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static int owned(const char *path, mode_t kind) {
    struct stat st;
    return lstat(path,&st)==0 && (st.st_mode&S_IFMT)==kind &&
           st.st_uid==geteuid() && (st.st_mode&077)==0;
}

// No credential operations, no caller-supplied paths, chat IDs or socket messages.
static int query(int fd, const char *root, const char *op, const char *prefix) {
    struct sockaddr_un addr={.sun_family=AF_UNIX};
    char dir[PATH_MAX];
    if (snprintf(dir,sizeof dir,"%s/private",root)>=(int)sizeof dir ||
        snprintf(addr.sun_path,sizeof addr.sun_path,"%s/grant.sock",dir)>=(int)sizeof addr.sun_path ||
        !owned(dir,S_IFDIR) || !owned(addr.sun_path,S_IFSOCK)) return 0;
    addr.sun_len=(unsigned char)(offsetof(struct sockaddr_un,sun_path)+strlen(addr.sun_path)+1);
    struct timeval timeout={1,0};
    int yes=1;
    uid_t uid;
    gid_t gid;
    if (setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&yes,sizeof yes) ||
        setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof timeout) ||
        setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof timeout) ||
        connect(fd,(struct sockaddr *)&addr,addr.sun_len) ||
        getpeereid(fd,&uid,&gid) || uid!=geteuid() ||
        send(fd,op,strlen(op),0)!=(ssize_t)strlen(op) || shutdown(fd,SHUT_WR)) return 0;
    char response[16385];
    size_t used=0;
    for (;;) {
        ssize_t n=recv(fd,response+used,sizeof response-used,0);
        if (n<0) return 0;
        if (!n) break;
        used+=(size_t)n;
        if (used>=sizeof response) return 0;
    }
    if (!strcmp(op,"status")) {
        if (used!=6 || memcmp(response,"active",6)) return 0;
        puts("xfinity · saved · router-check · active");
        return 1;
    }
    if (used<strlen(prefix) || memcmp(response,prefix,strlen(prefix)) ||
        response[used-1]!='\n') return 0;
    for (size_t i=0;i<used;i++) {
        unsigned char ch=response[i];
        if ((ch<32 && ch!='\n') || ch==127) return 0;
        if (ch>127) {
            if (ch!=0xc2 || i+1>=used || (unsigned char)response[++i]!=0xb7) return 0;
        }
    }
    fwrite(response,1,used,stdout);
    return 1;
}

int main(int argc,char **argv) {
    char path[PATH_MAX],root[PATH_MAX],script[PATH_MAX];
    uint32_t size=sizeof path;
    if (_NSGetExecutablePath(path,&size) || !realpath(path,root)) return 1;
    char *slash=strrchr(root,'/');
    if (!slash) return 1;
    *slash=0;
    const char *op=NULL,*prefix=NULL;
    if (argc>=3 && !strcmp(argv[1],"private")) {
        if (argc==4 && !strcmp(argv[2],"status") && !strcmp(argv[3],"xfinity"))
            op="status";
        if (argc==3 && (!strcmp(argv[2],"status") || !strcmp(argv[2],"list"))) {
            op="meta-list-v1"; prefix="Passkey registered · ";
        }
        if (argc==3 && !strcmp(argv[2],"permissions")) {
            op="meta-permissions-v1"; prefix="Xfinity checks · session active\n";
        }
    }
    if (op) {
        int fd=socket(AF_UNIX,SOCK_STREAM,0);
        if (fd>=0) {
            int done=query(fd,root,op,prefix);
            close(fd);
            if (done) return 0;
        }
        // A locked, unavailable, old or busy worker cannot supply a complete snapshot.
        // Use the same Python metadata handler directly. These arguments are fixed.
        if (snprintf(script,sizeof script,"%s/private_vault.py",root)>=(int)sizeof script) return 1;
        execl("/opt/homebrew/bin/python3","/opt/homebrew/bin/python3","-IB",script,
              argv[2],argc==4?argv[3]:NULL,(char *)NULL);
    } else {
        if (snprintf(script,sizeof script,"%s/home-vault.py",root)>=(int)sizeof script) return 1;
        argv[0]=script;
        execv(script,argv);
    }
    fputs("Home Vault unavailable.\n",stderr);
    return 1;
}
