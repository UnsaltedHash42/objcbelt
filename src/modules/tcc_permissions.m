#import "../ob.h"
#import <unistd.h>

@interface OBTCCPermissions : OBModule @end
@implementation OBTCCPermissions
OB_REGISTER()
+ (NSString *)moduleName { return @"tcc_permissions"; }
+ (NSString *)moduleDescription { return @"TCC permissions, Full Disk Access, accessibility grants"; }
+ (NSString *)mitreTechniques { return @"T1069,T1082"; }

// Modern TCC uses auth_value(2=allowed); older used allowed(1). Try both.
- (NSArray<NSArray<NSString *> *> *)grantsFrom:(NSString *)db {
    NSArray *rows = OBSqlRows(db, @"SELECT service, client FROM access WHERE auth_value >= 2 ORDER BY service");
    if (!rows) rows = OBSqlRows(db, @"SELECT service, client FROM access WHERE allowed = 1 ORDER BY service");
    return rows;
}

- (int)run {
    NSString *sysTCC = @"/Library/Application Support/com.apple.TCC/TCC.db";
    NSString *userTCC = [OBHome() stringByAppendingPathComponent:@"Library/Application Support/com.apple.TCC/TCC.db"];

    // Full Disk Access self-check: can we read the system TCC.db?
    if (access(sysTCC.fileSystemRepresentation, R_OK) == 0)
        [self finding:@"info" title:@"Current app context HAS Full Disk Access" details:@"" mitre:@"T1082"];
    else
        [self finding:@"low" title:@"Current app context does NOT have Full Disk Access" details:@"" mitre:@"T1082"];

    if (OBPathExists(userTCC)) {
        NSArray *grants = [self grantsFrom:userTCC];
        if (grants.count) {
            [self finding:@"info" title:[NSString stringWithFormat:@"User TCC grants (%lu)", (unsigned long)grants.count] details:@"" mitre:@"T1069"];
            for (NSArray *g in grants) {
                NSString *service = g[0], *client = g[1];
                if ([service isEqualToString:@"kTCCServiceScreenCapture"])
                    [self finding:@"medium" title:[NSString stringWithFormat:@"Screen Capture granted to: %@", client] details:@"" mitre:@"T1069"];
                else if ([service isEqualToString:@"kTCCServiceAccessibility"])
                    [self finding:@"medium" title:[NSString stringWithFormat:@"Accessibility granted to: %@", client] details:@"" mitre:@"T1069"];
                else if ([service isEqualToString:@"kTCCServiceSystemPolicyAllFiles"])
                    [self finding:@"medium" title:[NSString stringWithFormat:@"Full Disk Access granted to: %@", client] details:@"" mitre:@"T1069"];
                else if ([service isEqualToString:@"kTCCServiceCamera"])
                    [self finding:@"low" title:[NSString stringWithFormat:@"Camera access granted to: %@", client] details:@"" mitre:@"T1069"];
                else if ([service isEqualToString:@"kTCCServiceMicrophone"])
                    [self finding:@"low" title:[NSString stringWithFormat:@"Microphone access granted to: %@", client] details:@"" mitre:@"T1069"];
                else if ([service isEqualToString:@"kTCCServicePostEvent"])
                    [self finding:@"medium" title:[NSString stringWithFormat:@"Input monitoring granted to: %@", client] details:@"" mitre:@"T1069"];
            }
        } else {
            [self error:@"Cannot read user TCC database"];
        }
    } else {
        [self info:@"User TCC database not found (limited permissions info)"];
    }

    if (OBPathExists(sysTCC) && access(sysTCC.fileSystemRepresentation, R_OK) == 0) {
        NSArray *g = [self grantsFrom:sysTCC];
        if (g.count) [self finding:@"info" title:[NSString stringWithFormat:@"System TCC grants: %lu entries (readable)", (unsigned long)g.count] details:@"" mitre:@"T1069"];
    } else if (OBPathExists(sysTCC)) {
        [self info:@"System TCC database exists but not readable (need root)"];
    }
    return 0;
}
@end
