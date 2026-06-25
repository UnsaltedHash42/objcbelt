#import "../ob.h"
#import <IOKit/IOKitLib.h>
#import <CoreWLAN/CoreWLAN.h>
#import <OpenDirectory/OpenDirectory.h>
#import <sys/sysctl.h>
#import <sys/utsname.h>
#import <ifaddrs.h>
#import <arpa/inet.h>
#import <unistd.h>

extern CFDictionaryRef CGSessionCopyCurrentDictionary(void);

@interface OBSystemInfo : OBModule @end
@implementation OBSystemInfo
OB_REGISTER()
+ (NSString *)moduleName { return @"system_info"; }
+ (NSString *)moduleDescription { return @"System information, hardware, network interfaces, screen lock"; }
+ (NSString *)mitreTechniques { return @"T1082,T1016,T1033"; }

- (int)run {
    char host[256] = {0};
    gethostname(host, sizeof(host));
    [self finding:@"info" title:[NSString stringWithFormat:@"Hostname: %s", host] details:@"" mitre:@"T1082"];

    NSString *osver = OBSysctlStr("kern.osproductversion") ?: @"unknown";
    [self finding:@"info" title:[NSString stringWithFormat:@"macOS Version: %@", osver] details:@"" mitre:@"T1082"];

    NSString *build = OBSysctlStr("kern.osversion");
    if (build.length) [self info:[NSString stringWithFormat:@"Build: %@", build]];

    struct utsname un;
    if (uname(&un) == 0)
        [self finding:@"info" title:[NSString stringWithFormat:@"Kernel: %s", un.release] details:@"" mitre:@"T1082"];

    NSString *model = OBSysctlStr("hw.model") ?: @"";
    [self finding:@"info" title:[NSString stringWithFormat:@"Hardware Model: %@", model] details:@"" mitre:@"T1082"];
    if (model.length && ![model hasPrefix:@"Mac"])
        [self finding:@"medium" title:@"Host appears to be a VM"
              details:[NSString stringWithFormat:@"Hardware model: %@", model] mitre:@"T1082"];

    if (uname(&un) == 0) [self info:[NSString stringWithFormat:@"Architecture: %s", un.machine]];

    struct timeval bt; size_t btlen = sizeof(bt);
    if (sysctlbyname("kern.boottime", &bt, &btlen, NULL, 0) == 0) {
        NSDate *d = [NSDate dateWithTimeIntervalSince1970:bt.tv_sec];
        NSDateFormatter *f = [NSDateFormatter new];
        f.dateFormat = @"yyyy-MM-dd HH:mm:ss";
        [self finding:@"info" title:[NSString stringWithFormat:@"Last Boot: %@", [f stringFromDate:d]] details:@"" mitre:@"T1082"];
    }

    io_service_t hid = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOHIDSystem"));
    if (hid) {
        CFTypeRef idle = IORegistryEntryCreateCFProperty(hid, CFSTR("HIDIdleTime"), kCFAllocatorDefault, 0);
        if (idle) {
            uint64_t ns = 0; CFNumberGetValue((CFNumberRef)idle, kCFNumberSInt64Type, &ns);
            CFRelease(idle);
            [self info:[NSString stringWithFormat:@"Idle Time: %llus", ns / 1000000000ULL]];
        }
        IOObjectRelease(hid);
    }

    [self finding:@"info" title:[NSString stringWithFormat:@"Current User: %@", OBUser()] details:@"" mitre:@"T1033"];

    // Internal IPs via getifaddrs
    NSMutableArray *ips = [NSMutableArray new];
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) == 0) {
        for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
            if (p->ifa_addr && p->ifa_addr->sa_family == AF_INET) {
                char ip[INET_ADDRSTRLEN];
                struct sockaddr_in *s = (struct sockaddr_in *)p->ifa_addr;
                inet_ntop(AF_INET, &s->sin_addr, ip, sizeof(ip));
                NSString *a = [NSString stringWithUTF8String:ip];
                if (![a isEqualToString:@"127.0.0.1"] && ![ips containsObject:a]) [ips addObject:a];
            }
        }
        freeifaddrs(ifa);
    }
    if (ips.count) [self finding:@"info" title:[NSString stringWithFormat:@"Internal IPs: %@", OBJoin(ips, @", ")] details:@"" mitre:@"T1016"];

    // Wi-Fi SSID via CoreWLAN
    NSString *ssid = [[CWWiFiClient sharedWiFiClient] interface].ssid;
    if (ssid.length) [self finding:@"info" title:[NSString stringWithFormat:@"Wi-Fi SSID: %@", ssid] details:@"" mitre:@"T1016"];

    // Screen lock via CGSession
    NSString *locked = @"no";
    CFDictionaryRef sess = CGSessionCopyCurrentDictionary();
    if (sess) {
        CFBooleanRef v = CFDictionaryGetValue(sess, CFSTR("CGSSessionScreenIsLocked"));
        if (v && CFBooleanGetValue(v)) locked = @"yes";
        CFRelease(sess);
    }
    [self finding:@"info" title:[NSString stringWithFormat:@"Screen Locked: %@", locked] details:@"" mitre:@"T1082"];

    // AD binding via OpenDirectory
    ODSession *od = [ODSession defaultSession];
    NSArray *nodes = [od nodeNamesAndReturnError:nil];
    NSMutableArray *adnodes = [NSMutableArray new];
    for (NSString *n in nodes) if ([n hasPrefix:@"/Active Directory"]) [adnodes addObject:n];
    if (adnodes.count)
        [self finding:@"medium" title:@"Host joined to Active Directory" details:OBJoin(adnodes, @", ") mitre:@"T1082"];
    else if (OBPathExists(@"/Applications/NoMAD.app"))
        [self finding:@"low" title:@"NoMAD found — likely AD-authenticated" details:@"" mitre:@"T1082"];

    // Relevant env vars
    extern char **environ;
    NSMutableArray *envs = [NSMutableArray new];
    for (char **e = environ; *e; e++) {
        NSString *kv = [NSString stringWithUTF8String:*e];
        for (NSString *k in @[@"__CFBundleIdentifier", @"XPC_SERVICE_NAME", @"PACKAGE_PATH"])
            if ([kv hasPrefix:[k stringByAppendingString:@"="]]) [envs addObject:kv];
    }
    if (envs.count) [self info:[NSString stringWithFormat:@"Relevant env vars: %@", OBJoin(envs, @"; ")]];

    return 0;
}
@end
