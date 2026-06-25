#import "../ob.h"
#import <Security/Security.h>

@interface OBICloud : OBModule @end
@implementation OBICloud
OB_REGISTER()
+ (NSString *)moduleName { return @"icloud"; }
+ (NSString *)moduleDescription { return @"iCloud accounts, Find My Mac, iCloud Drive, iCloud Keychain"; }
+ (NSString *)mitreTechniques { return @"T1082,T1552.001"; }

- (int)run {
    NSString *home = OBHome();

    // iCloud account
    id mma = OBReadPlist([home stringByAppendingPathComponent:@"Library/Preferences/MobileMeAccounts.plist"]);
    if ([mma isKindOfClass:NSDictionary.class] && [mma[@"Accounts"] isKindOfClass:NSArray.class] && [mma[@"Accounts"] count]) {
        NSMutableArray *info = [NSMutableArray new];
        for (id acct in mma[@"Accounts"]) {
            if (acct[@"AccountID"]) [info addObject:[NSString stringWithFormat:@"AccountID=%@", acct[@"AccountID"]]];
            if (acct[@"DisplayName"]) [info addObject:[NSString stringWithFormat:@"DisplayName=%@", acct[@"DisplayName"]]];
            if (acct[@"LoggedIn"]) [info addObject:[NSString stringWithFormat:@"LoggedIn=%@", acct[@"LoggedIn"]]];
        }
        [self finding:@"info" title:@"iCloud account configured" details:OBJoin(info, @"; ") mitre:@"T1082"];
    } else {
        [self info:@"No iCloud account found"];
    }

    // Find My Mac
    id fmm = OBReadPlist(@"/Library/Preferences/com.apple.FindMyMac.plist");
    if ([fmm isKindOfClass:NSDictionary.class] && [fmm[@"FMMEnabled"] boolValue])
        [self finding:@"info" title:@"Find My Mac: ENABLED" details:@"Device can be remotely located/wiped" mitre:@"T1082"];
    else
        [self finding:@"low" title:@"Find My Mac: disabled or unknown" details:@"" mitre:@"T1082"];

    // iCloud Drive
    NSString *docs = [home stringByAppendingPathComponent:@"Library/Mobile Documents/com~apple~CloudDocs"];
    if (OBIsDir(docs)) {
        unsigned long long size = 0;
        NSDirectoryEnumerator *en = [[NSFileManager defaultManager] enumeratorAtPath:docs];
        while ([en nextObject]) size += [[en fileAttributes][NSFileSize] unsignedLongLongValue];
        [self finding:@"info" title:[NSString stringWithFormat:@"iCloud Drive active (local cache: %.1f MB)", size / 1048576.0] details:@"" mitre:@"T1005"];
    }

    // iCloud Keychain (best-effort: search-list keychain named iCloud)
    CFArrayRef list = NULL;
    if (SecKeychainCopySearchList(&list) == errSecSuccess && list) {
        for (CFIndex i = 0; i < CFArrayGetCount(list); i++) {
            char path[1024]; UInt32 len = sizeof(path);
            if (SecKeychainGetPath((SecKeychainRef)CFArrayGetValueAtIndex(list, i), &len, path) == errSecSuccess) {
                NSString *p = [NSString stringWithUTF8String:path];
                if ([p rangeOfString:@"icloud" options:NSCaseInsensitiveSearch].location != NSNotFound) {
                    [self finding:@"info" title:@"iCloud Keychain active" details:@"" mitre:@"T1555.001"];
                    break;
                }
            }
        }
        CFRelease(list);
    }

    return 0;
}
@end
