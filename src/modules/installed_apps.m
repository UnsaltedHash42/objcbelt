#import "../ob.h"
#import <IOKit/kext/KextManager.h>
#import <Security/Security.h>

@interface OBInstalledApps : OBModule @end
@implementation OBInstalledApps
OB_REGISTER()
+ (NSString *)moduleName { return @"installed_apps"; }
+ (NSString *)moduleDescription { return @"Applications, kernel extensions, system extensions, certificates"; }
+ (NSString *)mitreTechniques { return @"T1518,T1547.006,T1553.004"; }

- (int)run {
    // Applications (depth 2)
    NSMutableArray *apps = [NSMutableArray new];
    NSArray *(^findApps)(NSString *) = ^(NSString *dir) {
        NSMutableArray *o = [NSMutableArray new];
        for (NSString *e in OBDirEntries(dir)) {
            if ([e hasSuffix:@".app"]) [o addObject:[e stringByDeletingPathExtension]];
            else if (OBIsDir([dir stringByAppendingPathComponent:e]))
                for (NSString *e2 in OBDirEntries([dir stringByAppendingPathComponent:e]))
                    if ([e2 hasSuffix:@".app"]) [o addObject:[e2 stringByDeletingPathExtension]];
        }
        return o;
    };
    [apps addObjectsFromArray:findApps(@"/Applications")];
    if (apps.count) {
        [self finding:@"info" title:[NSString stringWithFormat:@"Installed applications: %lu", (unsigned long)apps.count] details:@"" mitre:@"T1518"];
        for (NSString *app in apps) {
            NSString *l = [app lowercaseString];
            if ([l containsString:@"virtualbox"] || [l containsString:@"vmware"] || [l containsString:@"parallels"] || [l containsString:@"utm"])
                [self finding:@"low" title:[NSString stringWithFormat:@"Virtualization software: %@", app] details:@"" mitre:@"T1518"];
            else if ([l containsString:@"wireshark"] || [l containsString:@"burp"] || [l containsString:@"nmap"] || [l containsString:@"metasploit"] || [l containsString:@"ghidra"] || [l containsString:@"hopper"])
                [self finding:@"low" title:[NSString stringWithFormat:@"Security/RE tool: %@", app] details:@"" mitre:@"T1518"];
            else if ([l containsString:@"teamviewer"] || [l containsString:@"anydesk"] || [l containsString:@"rustdesk"])
                [self finding:@"medium" title:[NSString stringWithFormat:@"Remote access tool: %@", app] details:@"" mitre:@"T1518"];
        }
    }

    // Kernel extensions via KextManager
    NSDictionary *kexts = (__bridge_transfer NSDictionary *)KextManagerCopyLoadedKextInfo(NULL, NULL);
    NSMutableArray *thirdParty = [NSMutableArray new];
    for (NSString *bid in kexts) if (![bid hasPrefix:@"com.apple"]) [thirdParty addObject:bid];
    if (thirdParty.count) [self finding:@"medium" title:[NSString stringWithFormat:@"Third-party kernel extensions (%lu)", (unsigned long)thirdParty.count] details:OBJoin(thirdParty, @"\n") mitre:@"T1547.006"];

    // System extensions via db.plist
    id sysextDB = OBReadPlist(@"/Library/SystemExtensions/db.plist");
    if ([sysextDB isKindOfClass:NSDictionary.class]) {
        NSMutableArray *se = [NSMutableArray new];
        for (id ext in sysextDB[@"extensions"]) {
            NSString *ident = ext[@"identifier"];
            NSString *state = [ext[@"state"] lowercaseString];
            if (ident && ![ident hasPrefix:@"com.apple"] && ([state containsString:@"enabled"] || [state containsString:@"activated"]))
                [se addObject:[NSString stringWithFormat:@"%@ (%@)", ident, ext[@"state"]]];
        }
        if (se.count) [self finding:@"info" title:[NSString stringWithFormat:@"Third-party system extensions (%lu)", (unsigned long)se.count] details:OBJoin(se, @"\n") mitre:@"T1547.006"];
    }

    // CA certificates (privileged — enumerating may prompt keychain access)
    if (OBContext.shared.privileged) {
        NSDictionary *q = @{ (__bridge id)kSecClass: (__bridge id)kSecClassCertificate,
                             (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitAll,
                             (__bridge id)kSecReturnRef: @YES };
        CFArrayRef result = NULL;
        if (SecItemCopyMatching((__bridge CFDictionaryRef)q, (CFTypeRef *)&result) == errSecSuccess && result) {
            NSArray *known = @[@"Apple", @"DigiCert", @"VeriSign", @"GlobalSign", @"Entrust", @"GeoTrust", @"Amazon", @"Sectigo"];
            NSMutableArray *nonStd = [NSMutableArray new];
            for (CFIndex i = 0; i < CFArrayGetCount(result); i++) {
                SecCertificateRef cert = (SecCertificateRef)CFArrayGetValueAtIndex(result, i);
                NSString *label = (__bridge_transfer NSString *)SecCertificateCopySubjectSummary(cert);
                if (!label) continue;
                BOOL isKnown = NO;
                for (NSString *k in known) if ([label rangeOfString:k options:NSCaseInsensitiveSearch].location != NSNotFound) { isKnown = YES; break; }
                if (!isKnown && nonStd.count < 15) [nonStd addObject:label];
            }
            CFRelease(result);
            if (nonStd.count) [self finding:@"medium" title:@"Non-standard CA certificates in keychains" details:OBJoin(nonStd, @", ") mitre:@"T1553.004"];
        }
    } else {
        [self info:@"Skipping certificate store check (use --privileged to enable)"];
    }

    // Homebrew
    for (NSString *prefix in @[@"/opt/homebrew", @"/usr/local"]) {
        NSString *cellar = [prefix stringByAppendingPathComponent:@"Cellar"];
        if (OBIsDir(cellar)) {
            NSUInteger n = OBDirEntries(cellar).count;
            [self finding:@"info" title:[NSString stringWithFormat:@"Homebrew packages installed: %lu", (unsigned long)n] details:prefix mitre:@"T1518"];
            break;
        }
    }

    return 0;
}
@end
