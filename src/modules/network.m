#import "../ob.h"
#import <SystemConfiguration/SystemConfiguration.h>
#import <libproc.h>
#import <sys/proc_info.h>
#import <sys/sysctl.h>
#import <sys/mount.h>
#import <net/route.h>
#import <netinet/in.h>
#import <netinet/tcp_fsm.h>
#import <arpa/inet.h>

#define ROUNDUP(a) ((a) > 0 ? (1 + (((a) - 1) | (sizeof(uint32_t) - 1))) : sizeof(uint32_t))

// TCP sockets per process: returns "procname:port" sorted-unique for the given state.
static NSArray<NSString *> *OBTCPSockets(int wantState) {
    int n = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
    if (n <= 0) return @[];
    int cap = n + 64;
    pid_t *pids = calloc(cap, sizeof(pid_t));
    n = proc_listpids(PROC_ALL_PIDS, 0, pids, cap * (int)sizeof(pid_t)) / (int)sizeof(pid_t);
    NSMutableSet *out = [NSMutableSet new];
    for (int i = 0; i < n; i++) {
        pid_t pid = pids[i];
        if (pid <= 0) continue;
        int bufSize = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
        if (bufSize <= 0) continue;
        struct proc_fdinfo *fds = malloc(bufSize);
        bufSize = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, bufSize);
        int count = bufSize / (int)PROC_PIDLISTFD_SIZE;
        char pname[256] = {0};
        proc_name(pid, pname, sizeof(pname));
        for (int j = 0; j < count; j++) {
            if (fds[j].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
            struct socket_fdinfo si;
            if (proc_pidfdinfo(pid, fds[j].proc_fd, PROC_PIDFDSOCKETINFO, &si, sizeof(si)) != sizeof(si)) continue;
            if (si.psi.soi_kind != SOCKINFO_TCP) continue;
            struct tcp_sockinfo *t = &si.psi.soi_proto.pri_tcp;
            if (t->tcpsi_state != wantState) continue;
            int port = ntohs(t->tcpsi_ini.insi_lport);
            [out addObject:[NSString stringWithFormat:@"%s:%d", pname, port]];
        }
        free(fds);
    }
    free(pids);
    return [[out allObjects] sortedArrayUsingSelector:@selector(compare:)];
}

static NSString *OBDefaultGateway(void) {
    int mib[6] = {CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_DUMP, 0};
    size_t len;
    if (sysctl(mib, 6, NULL, &len, NULL, 0) < 0) return nil;
    char *buf = malloc(len);
    if (sysctl(mib, 6, buf, &len, NULL, 0) < 0) { free(buf); return nil; }
    NSString *gw = nil;
    for (char *next = buf; next < buf + len;) {
        struct rt_msghdr *rtm = (struct rt_msghdr *)next;
        next += rtm->rtm_msglen;
        if (!(rtm->rtm_flags & RTF_GATEWAY)) continue;
        struct sockaddr *sa = (struct sockaddr *)(rtm + 1);
        struct sockaddr *addrs[RTAX_MAX] = {0};
        for (int i = 0; i < RTAX_MAX; i++) {
            if (rtm->rtm_addrs & (1 << i)) { addrs[i] = sa; sa = (struct sockaddr *)((char *)sa + ROUNDUP(sa->sa_len)); }
        }
        struct sockaddr_in *dst = (struct sockaddr_in *)addrs[RTAX_DST];
        struct sockaddr_in *g = (struct sockaddr_in *)addrs[RTAX_GATEWAY];
        if (dst && dst->sin_family == AF_INET && dst->sin_addr.s_addr == 0 && g && g->sin_family == AF_INET) {
            char ip[INET_ADDRSTRLEN]; inet_ntop(AF_INET, &g->sin_addr, ip, sizeof(ip));
            gw = [NSString stringWithUTF8String:ip]; break;
        }
    }
    free(buf);
    return gw;
}

static int OBArpCount(void) {
    int mib[6] = {CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_FLAGS, RTF_LLINFO};
    size_t len;
    if (sysctl(mib, 6, NULL, &len, NULL, 0) < 0 || len == 0) return 0;
    char *buf = malloc(len);
    if (sysctl(mib, 6, buf, &len, NULL, 0) < 0) { free(buf); return 0; }
    int c = 0;
    for (char *next = buf; next < buf + len;) {
        struct rt_msghdr *rtm = (struct rt_msghdr *)next;
        next += rtm->rtm_msglen; c++;
    }
    free(buf);
    return c;
}

@interface OBNetwork : OBModule @end
@implementation OBNetwork
OB_REGISTER()
+ (NSString *)moduleName { return @"network"; }
+ (NSString *)moduleDescription { return @"Active connections, listening ports, DNS, VPN profiles, network shares"; }
+ (NSString *)mitreTechniques { return @"T1049,T1016,T1046,T1135"; }

- (int)run {
    NSArray *listen = OBTCPSockets(TCPS_LISTEN);
    if (listen.count) [self finding:@"info" title:[NSString stringWithFormat:@"Listening services (%lu)", (unsigned long)listen.count] details:OBJoin(listen, @"\n") mitre:@"T1046"];

    NSArray *est = OBTCPSockets(TCPS_ESTABLISHED);
    if (est.count) {
        if (est.count > 30) est = [est subarrayWithRange:NSMakeRange(0, 30)];
        [self finding:@"info" title:[NSString stringWithFormat:@"Established connections (%lu)", (unsigned long)est.count] details:OBJoin(est, @"\n") mitre:@"T1049"];
    }

    // Network services via SystemConfiguration
    SCPreferencesRef prefs = SCPreferencesCreate(NULL, CFSTR("objcbelt"), NULL);
    if (prefs) {
        SCNetworkSetRef set = SCNetworkSetCopyCurrent(prefs);
        if (set) {
            CFArrayRef services = SCNetworkSetCopyServices(set);
            if (services) {
                NSMutableArray *names = [NSMutableArray new];
                for (CFIndex i = 0; i < CFArrayGetCount(services); i++) {
                    CFStringRef nm = SCNetworkServiceGetName((SCNetworkServiceRef)CFArrayGetValueAtIndex(services, i));
                    if (nm) [names addObject:(__bridge NSString *)nm];
                }
                if (names.count) [self info:[NSString stringWithFormat:@"Network services: %@", OBJoin(names, @", ")]];
                CFRelease(services);
            }
            CFRelease(set);
        }
        CFRelease(prefs);
    }

    // DNS via SCDynamicStore
    SCDynamicStoreRef store = SCDynamicStoreCreate(NULL, CFSTR("objcbelt"), NULL, NULL);
    if (store) {
        NSDictionary *dns = (__bridge_transfer NSDictionary *)SCDynamicStoreCopyValue(store, CFSTR("State:/Network/Global/DNS"));
        NSArray *servers = dns[@"ServerAddresses"];
        if (servers.count) [self finding:@"info" title:[NSString stringWithFormat:@"DNS servers: %@", OBJoin(servers, @", ")] details:@"" mitre:@"T1016"];
        NSArray *search = dns[@"SearchDomains"];
        if (search.count) [self finding:@"info" title:[NSString stringWithFormat:@"Search domains: %@", OBJoin(search, @", ")] details:@"" mitre:@"T1016"];

        NSDictionary *proxies = (__bridge_transfer NSDictionary *)SCDynamicStoreCopyProxies(NULL);
        if ([proxies[@"HTTPEnable"] boolValue]) {
            NSString *info = [NSString stringWithFormat:@"%@:%@", proxies[@"HTTPProxy"], proxies[@"HTTPPort"]];
            [self finding:@"medium" title:@"HTTP proxy enabled" details:info mitre:@"T1016"];
        }
        CFRelease(store);
    }

    // VPN configs via SystemConfiguration preferences plist
    id scprefs = OBReadPlist(@"/Library/Preferences/SystemConfiguration/preferences.plist");
    if ([scprefs isKindOfClass:NSDictionary.class]) {
        NSDictionary *svcs = scprefs[@"NetworkServices"];
        NSMutableArray *vpns = [NSMutableArray new];
        for (id k in svcs) {
            id iface = svcs[k][@"Interface"];
            NSString *type = iface[@"Type"];
            if ([type isEqualToString:@"VPN"] || [type isEqualToString:@"IPSec"] || [type isEqualToString:@"PPP"])
                [vpns addObject:svcs[k][@"UserDefinedName"] ?: type];
        }
        if (vpns.count) [self finding:@"medium" title:@"VPN configurations found" details:OBJoin(vpns, @", ") mitre:@"T1016"];
    }

    // Network extensions
    id ne = OBReadPlist(@"/Library/Preferences/com.apple.networkextension.plist");
    if ([ne isKindOfClass:NSDictionary.class] && [ne count])
        [self finding:@"info" title:@"Network extensions configured" details:[[ne allKeys] componentsJoinedByString:@", "] mitre:@"T1016"];

    // Mounted network/SMB volumes via getfsstat
    int fsn = getfsstat(NULL, 0, MNT_NOWAIT);
    if (fsn > 0) {
        struct statfs *mnts = calloc(fsn, sizeof(struct statfs));
        fsn = getfsstat(mnts, fsn * (int)sizeof(struct statfs), MNT_NOWAIT);
        NSMutableArray *netMounts = [NSMutableArray new];
        for (int i = 0; i < fsn; i++) {
            NSString *fst = [NSString stringWithUTF8String:mnts[i].f_fstypename];
            if ([fst isEqualToString:@"smbfs"] || [fst isEqualToString:@"nfs"] || [fst isEqualToString:@"afpfs"])
                [netMounts addObject:[NSString stringWithFormat:@"%s on %s (%@)", mnts[i].f_mntfromname, mnts[i].f_mntonname, fst]];
        }
        free(mnts);
        if (netMounts.count) [self finding:@"info" title:@"Network mounts" details:OBJoin(netMounts, @"\n") mitre:@"T1135"];
    }

    NSString *gw = OBDefaultGateway();
    if (gw) [self info:[NSString stringWithFormat:@"Default gateway: %@", gw]];

    int arp = OBArpCount();
    if (arp > 0) [self info:[NSString stringWithFormat:@"ARP entries: %d hosts on local network", arp]];

    return 0;
}
@end
