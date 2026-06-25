#import "ob.h"

NSString *OBMitreTechniqueName(NSString *tid) {
    static NSDictionary *m;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        m = @{
            @"T1005": @"Data from Local System",
            @"T1007": @"System Service Discovery",
            @"T1016": @"System Network Configuration Discovery",
            @"T1033": @"System Owner/User Discovery",
            @"T1046": @"Network Service Discovery",
            @"T1049": @"System Network Connections Discovery",
            @"T1057": @"Process Discovery",
            @"T1069": @"Permission Groups Discovery",
            @"T1074": @"Data Staged",
            @"T1082": @"System Information Discovery",
            @"T1087": @"Account Discovery",
            @"T1098.004": @"Account Manipulation: SSH Authorized Keys",
            @"T1119": @"Automated Collection",
            @"T1135": @"Network Share Discovery",
            @"T1195.001": @"Supply Chain Compromise: Compromise Software Dependencies",
            @"T1201": @"Password Policy Discovery",
            @"T1217": @"Browser Information Discovery",
            @"T1518": @"Software Discovery",
            @"T1518.001": @"Software Discovery: Security Software Discovery",
            @"T1539": @"Steal Web Session Cookie",
            @"T1543.001": @"Create or Modify System Process: Launch Agent",
            @"T1543.004": @"Create or Modify System Process: Launch Daemon",
            @"T1547.006": @"Boot or Logon Autostart Execution: Kernel Modules and Extensions",
            @"T1547.011": @"Boot or Logon Autostart Execution: Plist Modification",
            @"T1547.015": @"Boot or Logon Autostart Execution: Login Items",
            @"T1552.001": @"Unsecured Credentials: Credentials In Files",
            @"T1552.003": @"Unsecured Credentials: Bash History",
            @"T1553.004": @"Subvert Trust Controls: Install Root Certificate",
            @"T1555": @"Credentials from Password Stores",
            @"T1555.001": @"Credentials from Password Stores: Keychain",
            @"T1560": @"Archive Collected Data",
            @"T1562.001": @"Impair Defenses: Disable or Modify Tools",
            @"T1580": @"Cloud Infrastructure Discovery",
            @"T1592.002": @"Gather Victim Host Information: Software",
            @"T1053.003": @"Scheduled Task/Job: Cron",
            @"T1053.005": @"Scheduled Task/Job: At",
            @"T1614": @"System Location Discovery",
        };
    });
    NSString *n = m[tid];
    return n ?: [NSString stringWithFormat:@"Unknown (%@)", tid];
}

NSString *OBMitreTactic(NSString *tid) {
    static NSSet *collection, *cred, *persistence, *evasion, *initial;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        collection = [NSSet setWithArray:@[@"T1005",@"T1074",@"T1119",@"T1560",@"T1539",@"T1217"]];
        cred = [NSSet setWithArray:@[@"T1552.001",@"T1552.003",@"T1555",@"T1555.001"]];
        persistence = [NSSet setWithArray:@[@"T1543.001",@"T1543.004",@"T1547.006",
                       @"T1547.011",@"T1547.015",@"T1053.003",@"T1053.005",@"T1098.004"]];
        evasion = [NSSet setWithArray:@[@"T1562.001",@"T1553.004"]];
        initial = [NSSet setWithArray:@[@"T1195.001"]];
    });
    if ([collection containsObject:tid]) return @"Collection";
    if ([cred containsObject:tid]) return @"Credential Access";
    if ([persistence containsObject:tid]) return @"Persistence";
    if ([evasion containsObject:tid]) return @"Defense Evasion";
    if ([initial containsObject:tid]) return @"Initial Access";
    return @"Discovery";
}

void OBPrintMitreSummary(void) {
    OBContext *ctx = OBContext.shared;
    if (ctx.quiet) return;
    NSMutableSet *tactics = [NSMutableSet new];
    for (NSDictionary *f in ctx.allFindings) {
        NSString *t = f[@"mitre_technique"];
        if (t.length) [tactics addObject:OBMitreTactic(t)];
    }
    printf("\n%s=== MITRE ATT&CK Coverage ===%s\n",
           ctx.color ? "\033[1m" : "", ctx.color ? "\033[0m" : "");
    printf("  Tactics covered by findings in this run:\n");
    for (NSString *t in [[tactics allObjects] sortedArrayUsingSelector:@selector(compare:)])
        printf("  - %s\n", t.UTF8String);
}
