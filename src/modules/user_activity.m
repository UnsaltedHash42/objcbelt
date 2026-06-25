#import "../ob.h"
#import <AppKit/AppKit.h>

@interface OBUserActivity : OBModule @end
@implementation OBUserActivity
OB_REGISTER()
+ (NSString *)moduleName { return @"user_activity"; }
+ (NSString *)moduleDescription { return @"Recent documents, Airdrop, Bluetooth devices, clipboard"; }
+ (NSString *)mitreTechniques { return @"T1119,T1005,T1074"; }

- (int)run {
    NSString *home = OBHome();

    // Recent Finder locations (global domain)
    NSArray *recent = (__bridge_transfer NSArray *)CFPreferencesCopyAppValue(CFSTR("NSNavRecentPlaces"), kCFPreferencesAnyApplication);
    if ([recent isKindOfClass:NSArray.class] && recent.count) {
        NSArray *top = recent.count > 10 ? [recent subarrayWithRange:NSMakeRange(0, 10)] : recent;
        [self finding:@"info" title:@"Recent Finder locations" details:OBJoin(top, @"\n") mitre:@"T1005"];
    }

    id copyDest = OBPref(@"RecentMoveAndCopyDestinations", @"com.apple.finder");
    if ([copyDest isKindOfClass:NSArray.class] && [copyDest count])
        [self finding:@"info" title:@"Recent copy/move destinations" details:OBJoin(copyDest, @"\n") mitre:@"T1005"];

    // Clipboard via NSPasteboard
    NSString *clip = [[NSPasteboard generalPasteboard] stringForType:NSPasteboardTypeString];
    if (clip.length) {
        NSString *snip = clip.length > 500 ? [clip substringToIndex:500] : clip;
        [self finding:@"low" title:[NSString stringWithFormat:@"Clipboard contents (%lu chars)", (unsigned long)clip.length] details:snip mitre:@"T1119"];
    }

    // Alfred clipboard history
    NSString *alfred = [home stringByAppendingPathComponent:@"Library/Application Support/Alfred/Databases/clipboard.alfdb"];
    NSString *ac = OBSqlScalar(alfred, @"SELECT COUNT(*) FROM clipboard");
    if (ac) [self finding:@"low" title:[NSString stringWithFormat:@"Alfred clipboard history: %@ entries", ac] details:@"" mitre:@"T1119"];

    // Airdrop discoverability
    id ad = OBPref(@"DiscoverableMode", @"com.apple.sharingd");
    if ([ad isEqual:@"Everyone"])
        [self finding:@"medium" title:@"Airdrop set to: Everyone" details:@"Discoverable by any nearby Apple device" mitre:@"T1005"];
    else if ([ad isEqual:@"Contacts Only"])
        [self finding:@"info" title:@"Airdrop: Contacts Only" details:@"" mitre:@"T1005"];
    else
        [self info:@"Airdrop: off or unknown"];

    // Bluetooth paired devices — read the prefs plist directly (the IOBluetooth
    // API blocks initializing CoreBluetooth on hosts without a BT daemon).
    id bt = OBReadPlist(@"/Library/Preferences/com.apple.Bluetooth.plist");
    if ([bt isKindOfClass:NSDictionary.class]) {
        NSMutableArray *names = [NSMutableArray new];
        id cache = bt[@"DeviceCache"];
        if ([cache isKindOfClass:NSDictionary.class])
            for (id mac in cache) { id nm = cache[mac][@"Name"]; if ([nm isKindOfClass:NSString.class]) [names addObject:nm]; }
        if (names.count) [self finding:@"info" title:@"Bluetooth paired devices" details:OBJoin(names, @", ") mitre:@"T1005"];
    }

    // TextEdit unsaved docs
    NSString *te = [home stringByAppendingPathComponent:@"Library/Containers/com.apple.TextEdit/Data/Library/Autosave Information"];
    if (OBIsDir(te)) {
        NSUInteger n = OBDirEntries(te).count;
        if (n) [self finding:@"low" title:[NSString stringWithFormat:@"Unsaved TextEdit documents: %lu", (unsigned long)n] details:@"" mitre:@"T1005"];
    }

    // Stickies
    NSString *st = [home stringByAppendingPathComponent:@"Library/Containers/com.apple.Stickies/Data/Library/Stickies"];
    if (OBIsDir(st)) {
        NSUInteger n = 0; for (NSString *e in OBDirEntries(st)) if ([e hasSuffix:@".rtfd"]) n++;
        if (n) [self finding:@"low" title:[NSString stringWithFormat:@"Stickies notes: %lu", (unsigned long)n] details:@"" mitre:@"T1005"];
    }

    return 0;
}
@end
