#import "../ob.h"
#import <OpenDirectory/OpenDirectory.h>
#import <grp.h>
#import <unistd.h>
#import <utmpx.h>

@interface OBLocalUsers : OBModule @end
@implementation OBLocalUsers
OB_REGISTER()
+ (NSString *)moduleName { return @"local_users"; }
+ (NSString *)moduleDescription { return @"Local accounts, admin users, sudo access"; }
+ (NSString *)mitreTechniques { return @"T1087,T1033,T1069"; }

- (int)run {
    // Local users from /Users
    NSMutableArray *users = [NSMutableArray new];
    for (NSString *u in OBDirEntries(@"/Users"))
        if (![u isEqualToString:@"Shared"] && ![u hasPrefix:@"."]) [users addObject:u];
    if (users.count) [self finding:@"info" title:[NSString stringWithFormat:@"Local users: %@", OBJoin(users, @", ")] details:@"" mitre:@"T1087"];

    // Admin group members via getgrnam
    struct group *adm = getgrnam("admin");
    if (adm && adm->gr_mem) {
        NSMutableArray *m = [NSMutableArray new];
        for (char **p = adm->gr_mem; *p; p++) [m addObject:[NSString stringWithUTF8String:*p]];
        if (m.count) [self finding:@"medium" title:[NSString stringWithFormat:@"Admin group members: %@", OBJoin(m, @", ")] details:@"" mitre:@"T1069"];
    }

    // Current user groups
    int ng = getgroups(0, NULL);
    if (ng > 0) {
        gid_t *gids = calloc(ng, sizeof(gid_t));
        ng = getgroups(ng, gids);
        NSMutableArray *gn = [NSMutableArray new];
        for (int i = 0; i < ng; i++) {
            struct group *g = getgrgid(gids[i]);
            [gn addObject:g ? [NSString stringWithUTF8String:g->gr_name] : [@(gids[i]) stringValue]];
        }
        free(gids);
        if (gn.count) [self finding:@"info" title:[NSString stringWithFormat:@"Current user groups: %@", OBJoin(gn, @", ")] details:@"" mitre:@"T1069"];
    }

    // Sudoers (root-readable)
    NSString *sudoers = OBReadFile(@"/etc/sudoers");
    if (sudoers) {
        NSMutableArray *entries = [NSMutableArray new];
        for (NSString *line in [sudoers componentsSeparatedByString:@"\n"]) {
            NSString *t = [line stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
            if (t.length && ![t hasPrefix:@"#"] && ![t hasPrefix:@"Defaults"]) [entries addObject:t];
        }
        if (entries.count) [self finding:@"medium" title:@"Sudoers entries" details:OBJoin(entries, @"\n") mitre:@"T1069"];
    }

    // NOPASSWD scan (privileged; reads sudoers files instead of spawning sudo)
    if (OBContext.shared.privileged) {
        BOOL nopw = sudoers && [sudoers rangeOfString:@"NOPASSWD"].location != NSNotFound;
        for (NSString *f in OBDirEntries(@"/etc/sudoers.d")) {
            NSString *c = OBReadFile([@"/etc/sudoers.d" stringByAppendingPathComponent:f]);
            if (c && [c rangeOfString:@"NOPASSWD"].location != NSNotFound) nopw = YES;
        }
        if (nopw) [self finding:@"high" title:@"NOPASSWD sudo entries present" details:@"" mitre:@"T1069"];
    } else {
        [self info:@"Skipping sudoers NOPASSWD scan (use --privileged to enable)"];
    }

    // Recent logins via utmpx
    NSMutableArray *logins = [NSMutableArray new];
    setutxent();
    struct utmpx *u;
    while ((u = getutxent()) && logins.count < 5) {
        if (u->ut_type == USER_PROCESS)
            [logins addObject:[NSString stringWithFormat:@"%s on %s", u->ut_user, u->ut_line]];
    }
    endutxent();
    if (logins.count) [self finding:@"info" title:@"Recent logins" details:OBJoin(logins, @"\n") mitre:@"T1033"];

    // Password policy via OpenDirectory
    ODNode *node = [ODNode nodeWithSession:[ODSession defaultSession] name:@"/Local/Default" error:nil];
    ODRecord *rec = [node recordWithRecordType:kODRecordTypeUsers name:OBUser() attributes:nil error:nil];
    NSDictionary *pol = rec ? [rec accountPoliciesAndReturnError:nil] : nil;
    NSUInteger polCount = 0;
    for (id k in pol) if ([pol[k] isKindOfClass:NSArray.class]) polCount += [pol[k] count];
    if (polCount > 0) [self info:[NSString stringWithFormat:@"Password policies configured: %lu", (unsigned long)polCount]];
    else [self finding:@"low" title:@"No password policies configured" details:@"" mitre:@"T1201"];

    return 0;
}
@end
