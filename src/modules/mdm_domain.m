#import "../ob.h"
#import <OpenDirectory/OpenDirectory.h>

@interface OBMDMDomain : OBModule @end
@implementation OBMDMDomain
OB_REGISTER()
+ (NSString *)moduleName { return @"mdm_domain"; }
+ (NSString *)moduleDescription { return @"Active Directory binding, MDM enrollment, configuration profiles"; }
+ (NSString *)mitreTechniques { return @"T1082,T1069,T1518"; }

- (int)run {
    // Active Directory via OpenDirectory
    NSArray *nodes = [[ODSession defaultSession] nodeNamesAndReturnError:nil];
    NSMutableArray *ad = [NSMutableArray new];
    for (NSString *n in nodes) if ([n hasPrefix:@"/Active Directory"]) [ad addObject:n];
    if (ad.count) [self finding:@"medium" title:@"Host joined to Active Directory" details:OBJoin(ad, @", ") mitre:@"T1082"];

    // NoMAD
    if (OBPathExists(@"/Applications/NoMAD.app")) {
        id dom = OBPref(@"ADDomain", @"com.trusourcelabs.NoMAD");
        [self finding:@"info" title:[NSString stringWithFormat:@"NoMAD installed (AD domain: %@)", dom ?: @"unknown"] details:@"" mitre:@"T1082"];
    }

    if (OBPathExists(@"/Applications/Jamf Connect.app"))
        [self finding:@"info" title:@"Jamf Connect installed" details:@"" mitre:@"T1082"];

    // MDM enrollment markers (cloud config activation record)
    for (NSString *marker in @[@"/private/var/db/ConfigurationProfiles/Settings/.cloudConfigHasActivationRecord",
                               @"/private/var/db/ConfigurationProfiles/Settings/.cloudConfigRecordFound"]) {
        if (OBPathExists(marker)) { [self finding:@"info" title:@"Device is MDM enrolled (cloud config)" details:marker mitre:@"T1082"]; break; }
    }

    // Jamf
    if (OBPathExists(@"/usr/local/bin/jamf") || OBIsDir(@"/Library/Application Support/JAMF")) {
        [self finding:@"info" title:@"Jamf Pro MDM detected" details:@"" mitre:@"T1518"];
        id url = OBReadPlist(@"/Library/Preferences/com.jamfsoftware.jamf.plist");
        if ([url isKindOfClass:NSDictionary.class] && url[@"jss_url"])
            [self finding:@"info" title:[NSString stringWithFormat:@"Jamf server: %@", url[@"jss_url"]] details:@"" mitre:@"T1518"];
    }

    if (OBIsDir(@"/Library/Intune") || OBPathExists(@"/Library/Application Support/Microsoft/IntuneMAMSync"))
        [self finding:@"info" title:@"Microsoft Intune MDM detected" details:@"" mitre:@"T1518"];
    if (OBIsDir(@"/Library/Application Support/AirWatch"))
        [self finding:@"info" title:@"VMware Workspace ONE detected" details:@"" mitre:@"T1518"];
    if (OBIsDir(@"/Library/Kandji"))
        [self finding:@"info" title:@"Kandji MDM detected" details:@"" mitre:@"T1518"];

    // Managed preferences count
    NSString *managed = @"/Library/Managed Preferences";
    if (OBIsDir(managed)) {
        NSMutableArray *plists = [NSMutableArray new];
        NSDirectoryEnumerator *en = [[NSFileManager defaultManager] enumeratorAtPath:managed];
        for (NSString *f in en) if ([f hasSuffix:@".plist"]) [plists addObject:f];
        if (plists.count) [self finding:@"info" title:[NSString stringWithFormat:@"MDM-managed preferences: %lu policies", (unsigned long)plists.count] details:@"" mitre:@"T1518"];
    }

    return 0;
}
@end
