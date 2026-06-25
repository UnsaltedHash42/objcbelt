#import "../ob.h"
#import <IOKit/IOKitLib.h>
#import <unistd.h>

extern int csr_get_active_config(uint32_t *config);

@interface OBSecurityPosture : OBModule @end
@implementation OBSecurityPosture
OB_REGISTER()
+ (NSString *)moduleName { return @"security_posture"; }
+ (NSString *)moduleDescription { return @"SIP, Gatekeeper, FileVault, firewall, remote access status"; }
+ (NSString *)mitreTechniques { return @"T1518,T1082,T1562.001"; }

- (int)run {
    // SIP via csr syscall (0 == fully enabled)
    uint32_t cfg = 0;
    if (csr_get_active_config(&cfg) == 0 && cfg == 0)
        [self finding:@"info" title:@"SIP: enabled" details:@"" mitre:@"T1082"];
    else
        [self finding:@"critical" title:@"SIP is DISABLED or partially disabled"
              details:[NSString stringWithFormat:@"csr config flags: 0x%x", cfg] mitre:@"T1562.001"];

    // Gatekeeper master switch lives in root-only /var/db/SystemPolicy on modern macOS
    NSString *gkdb = @"/var/db/SystemPolicy";
    if (access(gkdb.fileSystemRepresentation, R_OK) == 0 &&
        OBSqlTableExists(gkdb, @"feature")) {
        NSString *v = OBSqlScalar(gkdb, @"SELECT value FROM feature WHERE name='gke'");
        BOOL enabled = !(v && [v isEqualToString:@"0"]);
        if (enabled) [self finding:@"info" title:@"Gatekeeper: enabled" details:@"" mitre:@"T1518"];
        else [self finding:@"high" title:@"Gatekeeper is DISABLED" details:@"Unsigned apps run without warning" mitre:@"T1562.001"];
    } else {
        [self info:@"Gatekeeper master state requires root to read on this macOS"];
    }

    // FileVault: Data-role APFS volume encryption (IOKit). NOTE: on Apple Silicon
    // the data volume is always encrypted at rest; "ON" here means the volume is
    // encrypted, not necessarily that a passphrase protects the key.
    BOOL dataEncrypted = NO;
    io_iterator_t it = 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault,
            IOServiceMatching("AppleAPFSVolume"), &it) == KERN_SUCCESS) {
        io_object_t obj;
        while ((obj = IOIteratorNext(it))) {
            CFTypeRef role = IORegistryEntryCreateCFProperty(obj, CFSTR("Role"), kCFAllocatorDefault, 0);
            CFTypeRef enc = IORegistryEntryCreateCFProperty(obj, CFSTR("Encrypted"), kCFAllocatorDefault, 0);
            BOOL isData = NO;
            if (role && CFGetTypeID(role) == CFArrayGetTypeID()) {
                CFArrayRef a = (CFArrayRef)role;
                for (CFIndex i = 0; i < CFArrayGetCount(a); i++)
                    if (CFEqual(CFArrayGetValueAtIndex(a, i), CFSTR("Data"))) isData = YES;
            }
            if (isData && enc && CFGetTypeID(enc) == CFBooleanGetTypeID() && CFBooleanGetValue((CFBooleanRef)enc))
                dataEncrypted = YES;
            if (role) CFRelease(role);
            if (enc) CFRelease(enc);
            IOObjectRelease(obj);
        }
        IOObjectRelease(it);
    }
    if (dataEncrypted)
        [self finding:@"info" title:@"FileVault/data volume: encrypted" details:@"" mitre:@"T1082"];
    else
        [self finding:@"high" title:@"Data volume NOT encrypted"
              details:@"Disk is not encrypted — data at risk if device stolen" mitre:@"T1082"];

    // Application Firewall: absence of the live alf plist == disabled
    NSString *alf = @"/Library/Preferences/com.apple.alf.plist";
    id alfpl = OBReadPlist(alf);
    if ([alfpl isKindOfClass:NSDictionary.class] && [alfpl[@"globalstate"] intValue] >= 1) {
        [self finding:@"info" title:@"Application Firewall: enabled" details:@"" mitre:@"T1518"];
        if ([alfpl[@"stealthenabled"] intValue] >= 1) [self info:@"Stealth mode: enabled"];
        else [self finding:@"low" title:@"Firewall stealth mode disabled" details:@"" mitre:@"T1518"];
    } else {
        [self finding:@"medium" title:@"Application Firewall is DISABLED" details:@"" mitre:@"T1562.001"];
    }

    // Remote Login (SSH) / Screen Sharing via launchd disabled-overrides
    id ov = OBReadPlist(@"/var/db/com.apple.xpc.launchd/disabled.plist");
    if ([ov isKindOfClass:NSDictionary.class]) {
        id ssh = ov[@"com.openssh.sshd"];
        if (ssh && ![ssh boolValue])
            [self finding:@"medium" title:@"Remote Login (SSH) is ON" details:@"" mitre:@"T1082"];
        else
            [self info:@"Remote Login (SSH): off"];
        id ss = ov[@"com.apple.screensharing"];
        if (ss && ![ss boolValue])
            [self finding:@"medium" title:@"Screen Sharing service is enabled" details:@"" mitre:@"T1082"];
    }

    if (OBProcRunning(@"ARDAgent"))
        [self finding:@"medium" title:@"Apple Remote Desktop agent is running" details:@"" mitre:@"T1082"];

    // XProtect version
    id xp = OBReadPlist(@"/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist");
    if ([xp isKindOfClass:NSDictionary.class] && xp[@"CFBundleShortVersionString"])
        [self finding:@"info" title:[NSString stringWithFormat:@"XProtect version: %@", xp[@"CFBundleShortVersionString"]] details:@"" mitre:@"T1518"];

    // MRT version (legacy; may be absent)
    id mrt = OBReadPlist(@"/Library/Apple/System/Library/CoreServices/MRT.app/Contents/Info.plist");
    if ([mrt isKindOfClass:NSDictionary.class] && mrt[@"CFBundleShortVersionString"])
        [self info:[NSString stringWithFormat:@"MRT version: %@", mrt[@"CFBundleShortVersionString"]]];

    // Automatic updates
    id su = OBReadPlist(@"/Library/Preferences/com.apple.SoftwareUpdate.plist");
    if ([su isKindOfClass:NSDictionary.class] && su[@"AutomaticCheckEnabled"]
        && ![su[@"AutomaticCheckEnabled"] boolValue])
        [self finding:@"medium" title:@"Automatic software updates disabled" details:@"" mitre:@"T1562.001"];

    return 0;
}
@end
