#import "../ob.h"
#import <unistd.h>

static NSString *OBWhich(NSString *bin) {
    const char *path = getenv("PATH");
    NSString *p = path ? [NSString stringWithUTF8String:path] : @"/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin";
    for (NSString *dir in [p componentsSeparatedByString:@":"]) {
        NSString *full = [dir stringByAppendingPathComponent:bin];
        if (access(full.fileSystemRepresentation, X_OK) == 0) return full;
    }
    return nil;
}

@interface OBDeveloperTools : OBModule @end
@implementation OBDeveloperTools
OB_REGISTER()
+ (NSString *)moduleName { return @"developer_tools"; }
+ (NSString *)moduleDescription { return @"Dev tools, package managers, Docker, Xcode, SDKs"; }
+ (NSString *)mitreTechniques { return @"T1592.002,T1518"; }

- (int)run {
    NSString *home = OBHome();

    // Xcode active developer dir via the xcode-select symlink
    char link[1024];
    ssize_t ll = readlink("/var/db/xcode_select_link", link, sizeof(link) - 1);
    NSString *xcodePath = nil;
    if (ll > 0) { link[ll] = 0; xcodePath = [NSString stringWithUTF8String:link]; }
    else if (OBIsDir(@"/Library/Developer/CommandLineTools")) xcodePath = @"/Library/Developer/CommandLineTools";
    if (xcodePath) {
        [self finding:@"info" title:[NSString stringWithFormat:@"Xcode developer dir: %@", xcodePath] details:@"" mitre:@"T1592.002"];
        // version.plist of the Xcode.app, if applicable
        NSString *vplist = [[[xcodePath stringByDeletingLastPathComponent] stringByDeletingLastPathComponent] stringByAppendingPathComponent:@"version.plist"];
        id vp = OBReadPlist(vplist);
        if ([vp isKindOfClass:NSDictionary.class] && vp[@"CFBundleShortVersionString"])
            [self info:[NSString stringWithFormat:@"Xcode %@", vp[@"CFBundleShortVersionString"]]];
    }

    // Homebrew
    for (NSString *prefix in @[@"/opt/homebrew", @"/usr/local"]) {
        NSString *cellar = [prefix stringByAppendingPathComponent:@"Cellar"];
        if (OBIsDir(cellar)) {
            [self finding:@"info" title:[NSString stringWithFormat:@"Homebrew installed at %@", prefix] details:@"" mitre:@"T1518"];
            NSMutableArray *sec = [NSMutableArray new];
            NSArray *secNames = @[@"nmap", @"wireshark", @"john", @"hashcat", @"hydra", @"sqlmap", @"nikto", @"gobuster", @"ffuf", @"burp", @"metasploit", @"radare2", @"ghidra", @"volatility"];
            for (NSString *pkg in OBDirEntries(cellar)) if ([secNames containsObject:[pkg lowercaseString]]) [sec addObject:pkg];
            if (sec.count) [self finding:@"low" title:@"Security tools via Homebrew" details:OBJoin(sec, @", ") mitre:@"T1592.002"];
            break;
        }
    }

    // Docker (presence only — querying the daemon needs the socket API)
    if (OBPathExists(@"/Applications/Docker.app") || OBWhich(@"docker") || OBIsDir([home stringByAppendingPathComponent:@".docker"]))
        [self finding:@"info" title:@"Docker installed" details:@"(daemon state not queried)" mitre:@"T1518"];

    // Language runtimes (presence + path; versions require execution)
    for (NSString *bin in @[@"python3", @"node", @"ruby", @"go", @"rustc"]) {
        NSString *path = OBWhich(bin);
        if (path) [self info:[NSString stringWithFormat:@"%@ present at %@", bin, path]];
    }

    // Pip / npm package counts via directory enumeration
    NSString *npmGlobal = nil;
    for (NSString *p in @[@"/opt/homebrew/lib/node_modules", @"/usr/local/lib/node_modules"])
        if (OBIsDir(p)) { npmGlobal = p; break; }
    if (npmGlobal) {
        NSUInteger n = 0; for (NSString *e in OBDirEntries(npmGlobal)) if (![e isEqualToString:@"npm"]) n++;
        if (n) [self info:[NSString stringWithFormat:@"Global npm packages: %lu", (unsigned long)n]];
    }

    // Git global config email
    NSString *gitcfg = OBReadFile([home stringByAppendingPathComponent:@".gitconfig"]);
    if (gitcfg) for (NSString *line in [gitcfg componentsSeparatedByString:@"\n"]) {
        NSString *t = [line stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if ([t hasPrefix:@"email"]) {
            NSArray *kv = [t componentsSeparatedByString:@"="];
            if (kv.count == 2) { [self finding:@"info" title:[NSString stringWithFormat:@"Git user: %@", [kv[1] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]]] details:@"" mitre:@"T1592.002"]; break; }
        }
    }

    return 0;
}
@end
