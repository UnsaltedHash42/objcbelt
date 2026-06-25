#import "../ob.h"

@interface OBSecurityTools : OBModule @end
@implementation OBSecurityTools
OB_REGISTER()
+ (NSString *)moduleName { return @"security_tools"; }
+ (NSString *)moduleDescription { return @"Detect installed security, EDR, and monitoring tools"; }
+ (NSString *)mitreTechniques { return @"T1518.001"; }

- (int)run {
    // name | process substring | file1 | file2
    NSArray *tools = @[
        @[@"CrowdStrike Falcon", @"falcond", @"/Library/CS/falcond", @"/Applications/Falcon.app/Contents/Resources"],
        @[@"SentinelOne", @"sentinel", @"/Library/Sentinel", @""],
        @[@"Carbon Black", @"CbOsxSensor", @"/Applications/CarbonBlack/CbOsxSensorService", @"/Applications/Confer.app"],
        @[@"ESET", @"ERAAgent", @"/Library/Application Support/com.eset.remoteadministrator.agent", @""],
        @[@"Little Snitch", @"LittleSnitch", @"/Library/Little Snitch", @""],
        @[@"FireEye HX", @"xagt", @"/Library/FireEye/xagt", @""],
        @[@"Cisco AMP", @"ampdaemon", @"/opt/cisco/amp", @""],
        @[@"JAMF", @"jamf", @"/usr/local/bin/jamf", @"/usr/local/jamf"],
        @[@"Malwarebytes", @"RTProtectionDaemon", @"/Library/Application Support/Malwarebytes", @""],
        @[@"osquery", @"osqueryd", @"/usr/local/bin/osqueryi", @"/usr/local/bin/osqueryd"],
        @[@"Sophos", @"SophosScanD", @"/Library/Sophos Anti-Virus", @""],
        @[@"LuLu Firewall", @"LuLu", @"/Library/Objective-See/Lulu", @"/Applications/LuLu.app"],
        @[@"BlockBlock", @"BlockBlock", @"/Applications/BlockBlock Helper.app", @""],
        @[@"OverSight", @"OverSight", @"/Applications/OverSight.app", @""],
        @[@"KnockKnock", @"KnockKnock", @"/Applications/KnockKnock.app", @""],
        @[@"ReiKey", @"ReiKey", @"/Applications/ReiKey.app", @""],
        @[@"ProcessMonitor", @"ProcessMonitor", @"/Applications/ProcessMonitor.app", @""],
        @[@"FileMonitor", @"FileMonitor", @"/Applications/FileMonitor.app", @""],
        @[@"Netiquette", @"Netiquette", @"/Applications/Netiquette.app", @""],
        @[@"OpenDNS", @"OpenDNSDiagnostic", @"/Library/Application Support/OpenDNS Roaming Client", @""],
        @[@"GlobalProtect", @"PanGPS", @"/Library/PaloAltoNetworks", @""],
        @[@"Pulse VPN", @"PulseTray", @"/Applications/Pulse Secure.app", @""],
        @[@"Microsoft Defender", @"wdavdaemon", @"/Library/Application Support/Microsoft Defender", @""],
        @[@"Kandji", @"kandji-daemon", @"/Library/Kandji", @""],
        @[@"Huntress", @"huntress", @"/Library/Huntress", @""],
        @[@"Tanium", @"TaniumClient", @"/Library/Tanium", @""],
    ];

    int found = 0;
    for (NSArray *t in tools) {
        NSString *name = t[0], *proc = t[1], *f1 = t[2], *f2 = t[3];
        NSMutableArray *via = [NSMutableArray new];
        if (proc.length && OBProcRunning(proc)) [via addObject:@"running process"];
        if ((f1.length && OBPathExists(f1)) || (f2.length && OBPathExists(f2))) [via addObject:@"installed files"];
        if (via.count) {
            [self finding:@"info" title:[NSString stringWithFormat:@"%@ detected", name]
                  details:[NSString stringWithFormat:@"Via: %@", OBJoin(via, @" + ")] mitre:@"T1518.001"];
            found = 1;
        }
    }
    if (!found)
        [self finding:@"high" title:@"No security products detected"
              details:@"No EDR, AV, or monitoring tools found on this host" mitre:@"T1518.001"];
    return 0;
}
@end
