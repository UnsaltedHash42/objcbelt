#import "../ob.h"
#import <sys/stat.h>

static BOOL OBIsExecFile(NSString *p) {
    struct stat st;
    return stat(p.fileSystemRepresentation, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0111);
}
static NSArray<NSString *> *OBPlistsIn(NSString *dir, BOOL stripApple) {
    NSMutableArray *out = [NSMutableArray new];
    for (NSString *f in OBDirEntries(dir)) {
        if (![f hasSuffix:@".plist"]) continue;
        if (stripApple && [f hasPrefix:@"com.apple"]) continue;
        [out addObject:f];
    }
    return out;
}

@interface OBPersistence : OBModule @end
@implementation OBPersistence
OB_REGISTER()
+ (NSString *)moduleName { return @"persistence"; }
+ (NSString *)moduleDescription { return @"LaunchAgents, LaunchDaemons, login items, cron, hooks, hidden executables"; }
+ (NSString *)mitreTechniques { return @"T1543.001,T1543.004,T1547.011,T1547.015,T1053.003,T1053.005"; }

- (int)run {
    NSString *home = OBHome();

    NSArray *ua = OBPlistsIn([home stringByAppendingPathComponent:@"Library/LaunchAgents"], NO);
    if (ua.count) [self finding:@"medium" title:[NSString stringWithFormat:@"User LaunchAgents (%lu)", (unsigned long)ua.count] details:OBJoin(ua, @", ") mitre:@"T1543.001"];

    NSArray *sa = OBPlistsIn(@"/Library/LaunchAgents", YES);
    if (sa.count) [self finding:@"medium" title:@"Third-party system LaunchAgents" details:OBJoin(sa, @", ") mitre:@"T1543.001"];

    NSArray *sd = OBPlistsIn(@"/Library/LaunchDaemons", YES);
    if (sd.count) [self finding:@"medium" title:@"Third-party LaunchDaemons" details:OBJoin(sd, @", ") mitre:@"T1543.004"];

    // Background Task Management (.btm) — best-effort string extraction (root-readable)
    NSString *btmDir = @"/private/var/db/com.apple.backgroundtaskmanagement";
    for (NSString *f in OBDirEntries(btmDir)) {
        if (![f hasSuffix:@".btm"]) continue;
        NSData *d = [NSData dataWithContentsOfFile:[btmDir stringByAppendingPathComponent:f]];
        if (!d) continue;
        NSMutableSet *items = [NSMutableSet new];
        const unsigned char *b = d.bytes; NSUInteger run = 0; char cur[256];
        for (NSUInteger i = 0; i < d.length && items.count < 30; i++) {
            unsigned char c = b[i];
            if (c >= 0x20 && c < 0x7f && run < sizeof(cur) - 1) cur[run++] = c;
            else { if (run >= 6) { cur[run] = 0; NSString *s = [NSString stringWithUTF8String:cur];
                        if ([s containsString:@"."] && ![s hasPrefix:@"NS"]) [items addObject:s]; } run = 0; }
        }
        if (items.count) { [self finding:@"info" title:@"Background Task Management items" details:OBJoin([items allObjects], @"\n") mitre:@"T1547.015"]; break; }
    }

    // Legacy login items
    id li = OBReadPlist([home stringByAppendingPathComponent:@"Library/Preferences/com.apple.loginitems.plist"]);
    if ([li isKindOfClass:NSDictionary.class]) {
        NSMutableArray *names = [NSMutableArray new];
        id custom = li[@"SessionItems"][@"CustomListItems"];
        if ([custom isKindOfClass:NSArray.class]) for (id item in custom) if ([item[@"Name"] isKindOfClass:NSString.class]) [names addObject:item[@"Name"]];
        if (names.count) [self finding:@"medium" title:@"Login items (plist)" details:OBJoin(names, @", ") mitre:@"T1547.015"];
    }

    // Cron
    NSString *userTab = OBReadFile([@"/usr/lib/cron/tabs" stringByAppendingPathComponent:OBUser()]);
    if (userTab.length) [self finding:@"medium" title:@"User cron jobs found" details:userTab mitre:@"T1053.003"];
    NSString *sysCron = OBReadFile(@"/etc/crontab");
    if (sysCron) {
        NSMutableArray *lines = [NSMutableArray new];
        for (NSString *l in [sysCron componentsSeparatedByString:@"\n"]) {
            NSString *t = [l stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
            if (t.length && ![t hasPrefix:@"#"]) [lines addObject:t];
        }
        if (lines.count) [self finding:@"medium" title:@"System crontab entries" details:OBJoin(lines, @"\n") mitre:@"T1053.003"];
    }

    // at jobs
    NSArray *atJobs = OBDirEntries(@"/var/at/jobs");
    NSMutableArray *real = [NSMutableArray new];
    for (NSString *j in atJobs) if (![j hasPrefix:@"."]) [real addObject:j];
    if (real.count) [self finding:@"medium" title:@"'at' jobs scheduled" details:OBJoin(real, @", ") mitre:@"T1053.005"];

    // Login/Logout hooks
    id lw = OBReadPlist(@"/private/var/root/Library/Preferences/com.apple.loginwindow.plist");
    id lwGlobal = OBReadPlist(@"/Library/Preferences/com.apple.loginwindow.plist");
    for (id d in @[lw ?: [NSNull null], lwGlobal ?: [NSNull null]]) {
        if (![d isKindOfClass:NSDictionary.class]) continue;
        if (d[@"LoginHook"]) [self finding:@"high" title:@"LoginHook configured" details:[d[@"LoginHook"] description] mitre:@"T1547.011"];
        if (d[@"LogoutHook"]) [self finding:@"high" title:@"LogoutHook configured" details:[d[@"LogoutHook"] description] mitre:@"T1547.011"];
    }

    // Legacy StartupItems
    NSArray *startup = OBDirEntries(@"/Library/StartupItems");
    if (startup.count) [self finding:@"high" title:@"Legacy StartupItems found" details:OBJoin(startup, @", ") mitre:@"T1547.011"];

    // Hidden executables in temp dirs
    NSMutableArray *hidden = [NSMutableArray new];
    for (NSString *d in @[@"/tmp", @"/var/tmp", @"/private/var/tmp"])
        for (NSString *f in OBDirEntries(d)) {
            NSString *p = [d stringByAppendingPathComponent:f];
            if ([f hasPrefix:@"."] && OBIsExecFile(p)) [hidden addObject:p];
        }
    if (hidden.count) [self finding:@"critical" title:@"Hidden executables in temp directories" details:OBJoin(hidden, @"\n") mitre:@"T1543.001"];

    // Executables in /Users/Shared
    NSMutableArray *shared = [NSMutableArray new];
    for (NSString *f in OBDirEntries(@"/Users/Shared")) {
        NSString *p = [@"/Users/Shared" stringByAppendingPathComponent:f];
        if (OBIsExecFile(p)) [shared addObject:p];
        if (shared.count >= 10) break;
    }
    if (shared.count) [self finding:@"high" title:@"Executables in /Users/Shared" details:OBJoin(shared, @"\n") mitre:@"T1543.001"];

    // Periodic scripts
    for (NSString *d in @[@"/etc/periodic/daily", @"/etc/periodic/weekly", @"/etc/periodic/monthly"]) {
        NSUInteger n = 0; for (NSString *f in OBDirEntries(d)) if (![f hasSuffix:@".bak"]) n++;
        if (n) [self info:[NSString stringWithFormat:@"Periodic scripts in %@: %lu", d, (unsigned long)n]];
    }

    return 0;
}
@end
