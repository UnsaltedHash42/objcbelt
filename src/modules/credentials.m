#import "../ob.h"
#import <Security/Security.h>

static NSArray<NSString *> *OBKeychainPaths(void) {
    CFArrayRef list = NULL;
    if (SecKeychainCopySearchList(&list) != errSecSuccess || !list) return @[];
    NSMutableArray *out = [NSMutableArray new];
    for (CFIndex i = 0; i < CFArrayGetCount(list); i++) {
        SecKeychainRef kc = (SecKeychainRef)CFArrayGetValueAtIndex(list, i);
        char path[1024]; UInt32 len = sizeof(path);
        if (SecKeychainGetPath(kc, &len, path) == errSecSuccess)
            [out addObject:[NSString stringWithUTF8String:path]];
    }
    CFRelease(list);
    return out;
}

// Recursive file search up to maxDepth for an exact filename (prunes noise/symlinks).
static void OBFindNamed(NSString *root, NSString *name, int depth, NSMutableArray *out, int limit) {
    if (depth < 0 || out.count >= (NSUInteger)limit) return;
    for (NSString *e in OBDirEntries(root)) {
        NSString *p = [root stringByAppendingPathComponent:e];
        if ([e isEqualToString:name] && !OBIsDir(p)) { [out addObject:p]; if (out.count >= (NSUInteger)limit) return; }
        else if (!OBPruneDir(e) && OBIsDirNoSymlink(p)) OBFindNamed(p, name, depth - 1, out, limit);
    }
}

@interface OBCredentials : OBModule @end
@implementation OBCredentials
OB_REGISTER()
+ (NSString *)moduleName { return @"credentials"; }
+ (NSString *)moduleDescription { return @"SSH keys, cloud credentials, tokens, keychain info"; }
+ (NSString *)mitreTechniques { return @"T1552.001,T1555,T1555.001"; }

- (int)run {
    NSString *home = OBHome();
    NSString *(^h)(NSString *) = ^(NSString *p){ return [home stringByAppendingPathComponent:p]; };

    // SSH keys
    NSString *sshDir = h(@".ssh");
    if (OBIsDir(sshDir)) {
        NSMutableArray *keys = [NSMutableArray new];
        for (NSString *f in OBDirEntries(sshDir))
            if ([f hasPrefix:@"id_"] && ![f hasSuffix:@".pub"]) [keys addObject:[sshDir stringByAppendingPathComponent:f]];
        if (keys.count) [self finding:@"high" title:[NSString stringWithFormat:@"SSH private keys found (%lu)", (unsigned long)keys.count] details:OBJoin(keys, @"\n") mitre:@"T1552.001"];

        NSString *cfg = OBReadFile(h(@".ssh/config"));
        if (cfg) {
            NSMutableArray *hosts = [NSMutableArray new];
            for (NSString *line in [cfg componentsSeparatedByString:@"\n"]) {
                NSString *t = [line stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
                if ([[t lowercaseString] hasPrefix:@"host "]) [hosts addObject:[[t substringFromIndex:5] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]]];
            }
            [self finding:@"medium" title:@"SSH config with hosts" details:OBJoin(hosts, @", ") mitre:@"T1552.001"];
        }

        NSArray *ak = OBReadLines(h(@".ssh/authorized_keys"));
        if (ak) [self finding:@"medium" title:[NSString stringWithFormat:@"authorized_keys present (%lu keys)", (unsigned long)ak.count] details:@"" mitre:@"T1098.004"];
    }

    // AWS
    if (OBIsDir(h(@".aws"))) {
        [self finding:@"high" title:@"AWS credentials directory found" details:@"~/.aws/" mitre:@"T1552.001"];
        NSString *creds = OBReadFile(h(@".aws/credentials"));
        if (creds) {
            NSMutableArray *profiles = [NSMutableArray new];
            for (NSString *line in [creds componentsSeparatedByString:@"\n"])
                if ([line hasPrefix:@"["]) [profiles addObject:[[line stringByReplacingOccurrencesOfString:@"[" withString:@""] stringByReplacingOccurrencesOfString:@"]" withString:@""]];
            if (profiles.count) [self finding:@"high" title:@"AWS credential profiles" details:OBJoin(profiles, @", ") mitre:@"T1552.001"];
        }
    }

    // GCP
    if (OBPathExists(h(@".config/gcloud/credentials.db")))
        [self finding:@"high" title:@"GCP credentials database found" details:@"~/.config/gcloud/credentials.db" mitre:@"T1552.001"];
    if (OBIsDir(h(@".config/gcloud"))) {
        NSUInteger n = 0;
        for (NSString *f in OBDirEntries(h(@".config/gcloud"))) if ([f hasSuffix:@".json"]) n++;
        if (n > 0) [self finding:@"high" title:[NSString stringWithFormat:@"GCP service account keys (%lu files)", (unsigned long)n] details:@"~/.config/gcloud/" mitre:@"T1552.001"];
    }

    // Azure
    if (OBIsDir(h(@".azure"))) {
        [self finding:@"high" title:@"Azure credentials directory found" details:@"~/.azure/" mitre:@"T1552.001"];
        if (OBPathExists(h(@".azure/accessTokens.json")))
            [self finding:@"critical" title:@"Azure access tokens file" details:@"~/.azure/accessTokens.json" mitre:@"T1552.001"];
    }

    // Terraform
    NSMutableArray *tf = [NSMutableArray new];
    OBFindNamed(home, @"terraform.tfstate", 3, tf, 5);
    if (tf.count) [self finding:@"high" title:@"Terraform state files found" details:OBJoin(tf, @"\n") mitre:@"T1552.001"];

    // Kubernetes
    NSString *kube = OBReadFile(h(@".kube/config"));
    if (kube) {
        NSUInteger ctx = [[kube componentsSeparatedByString:@"- context:"] count] - 1;
        [self finding:@"high" title:[NSString stringWithFormat:@"Kubernetes config found (%lu contexts)", (unsigned long)ctx] details:@"~/.kube/config" mitre:@"T1552.001"];
    }

    if (OBPathExists(h(@".config/gh/hosts.yml"))) [self finding:@"medium" title:@"GitHub CLI token found" details:@"~/.config/gh/hosts.yml" mitre:@"T1552.001"];
    if (OBPathExists(h(@".config/doctl/config.yaml"))) [self finding:@"medium" title:@"DigitalOcean CLI config found" details:@"~/.config/doctl/config.yaml" mitre:@"T1552.001"];

    NSString *netrc = OBReadFile(h(@".netrc"));
    if (netrc) {
        NSUInteger n = 0;
        for (NSString *line in [netrc componentsSeparatedByString:@"\n"]) if ([line hasPrefix:@"machine"]) n++;
        [self finding:@"medium" title:[NSString stringWithFormat:@".netrc with %lu entries", (unsigned long)n] details:@"May contain plaintext passwords" mitre:@"T1552.001"];
    }

    NSArray *kc = OBKeychainPaths();
    if (kc.count) [self finding:@"info" title:@"Available keychains" details:OBJoin(kc, @", ") mitre:@"T1555.001"];

    return 0;
}
@end
