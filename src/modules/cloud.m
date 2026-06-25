#import "../ob.h"

static void OBFindMatch(NSString *root, NSString *exact, NSString *suffix, int depth, NSMutableArray *out, int limit) {
    if (depth < 0 || out.count >= (NSUInteger)limit) return;
    for (NSString *e in OBDirEntries(root)) {
        NSString *p = [root stringByAppendingPathComponent:e];
        BOOL match = (exact && [e isEqualToString:exact]) || (suffix && [e hasSuffix:suffix]);
        if (match && !OBIsDir(p)) { [out addObject:p]; if (out.count >= (NSUInteger)limit) return; }
        else if (!OBPruneDir(e) && OBIsDirNoSymlink(p)) OBFindMatch(p, exact, suffix, depth - 1, out, limit);
    }
}

@interface OBCloud : OBModule @end
@implementation OBCloud
OB_REGISTER()
+ (NSString *)moduleName { return @"cloud"; }
+ (NSString *)moduleDescription { return @"Cloud provider configs, Terraform, Kubernetes, container registries"; }
+ (NSString *)mitreTechniques { return @"T1552.001,T1580"; }

- (int)run {
    NSString *home = OBHome();
    NSString *(^h)(NSString *) = ^(NSString *p){ return [home stringByAppendingPathComponent:p]; };
    NSArray *(^iniSections)(NSString *) = ^(NSString *content) {
        NSMutableArray *s = [NSMutableArray new];
        for (NSString *line in [content componentsSeparatedByString:@"\n"])
            if ([line hasPrefix:@"["]) [s addObject:[[line stringByReplacingOccurrencesOfString:@"[" withString:@""] stringByReplacingOccurrencesOfString:@"]" withString:@""]];
        return s;
    };

    // AWS
    if (OBIsDir(h(@".aws"))) {
        NSString *creds = OBReadFile(h(@".aws/credentials"));
        if (creds) { NSArray *p = iniSections(creds); if (p.count) [self finding:@"high" title:[NSString stringWithFormat:@"AWS credential profiles: %@", OBJoin(p, @", ")] details:@"~/.aws/credentials" mitre:@"T1552.001"]; }
        NSString *cfg = OBReadFile(h(@".aws/config"));
        if (cfg) {
            NSMutableArray *p = [NSMutableArray new];
            for (NSString *s in iniSections(cfg)) [p addObject:[s stringByReplacingOccurrencesOfString:@"profile " withString:@""]];
            if (p.count) [self finding:@"info" title:[NSString stringWithFormat:@"AWS config profiles: %@", OBJoin(p, @", ")] details:@"" mitre:@"T1580"];
        }
        if (OBIsDir(h(@".aws/sso/cache"))) {
            NSUInteger n = 0; for (NSString *f in OBDirEntries(h(@".aws/sso/cache"))) if ([f hasSuffix:@".json"]) n++;
            if (n) [self finding:@"medium" title:[NSString stringWithFormat:@"AWS SSO cache tokens (%lu)", (unsigned long)n] details:@"" mitre:@"T1552.001"];
        }
    }

    // GCP
    if (OBIsDir(h(@".config/gcloud"))) {
        NSString *props = OBReadFile(h(@".config/gcloud/properties"));
        if (props) for (NSString *line in [props componentsSeparatedByString:@"\n"])
            if ([[line stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]] hasPrefix:@"account"]) {
                NSArray *kv = [line componentsSeparatedByString:@"="];
                if (kv.count == 2) [self finding:@"medium" title:[NSString stringWithFormat:@"GCP active account: %@", [kv[1] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]]] details:@"" mitre:@"T1580"];
            }
        NSUInteger n = 0; for (NSString *f in OBDirEntries(h(@".config/gcloud"))) if ([f hasSuffix:@".json"]) n++;
        if (n) [self finding:@"high" title:[NSString stringWithFormat:@"GCP service account keys (%lu)", (unsigned long)n] details:@"" mitre:@"T1552.001"];
    }

    // Azure
    if (OBIsDir(h(@".azure"))) {
        if (OBPathExists(h(@".azure/accessTokens.json"))) [self finding:@"critical" title:@"Azure access tokens on disk" details:@"~/.azure/accessTokens.json" mitre:@"T1552.001"];
        if (OBPathExists(h(@".azure/azureProfile.json"))) [self finding:@"medium" title:@"Azure profile found" details:@"~/.azure/azureProfile.json" mitre:@"T1580"];
    }

    // Terraform
    NSMutableArray *tf = [NSMutableArray new];
    OBFindMatch(home, @"terraform.tfstate", nil, 4, tf, 5);
    if (tf.count) [self finding:@"high" title:@"Terraform state files (may contain secrets)" details:OBJoin(tf, @"\n") mitre:@"T1552.001"];
    NSMutableArray *tfv = [NSMutableArray new];
    OBFindMatch(home, nil, @".tfvars", 4, tfv, 5);
    if (tfv.count) [self finding:@"medium" title:@"Terraform variable files" details:OBJoin(tfv, @"\n") mitre:@"T1552.001"];

    // Kubernetes
    NSString *kube = OBReadFile(h(@".kube/config"));
    if (kube) {
        NSMutableArray *ctx = [NSMutableArray new];
        for (NSString *line in [kube componentsSeparatedByString:@"\n"]) {
            NSRange r = [line rangeOfString:@"name:"];
            if (r.location != NSNotFound && [line rangeOfString:@"#"].location == NSNotFound)
                [ctx addObject:[[line substringFromIndex:r.location + r.length] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]]];
        }
        [self finding:@"high" title:[NSString stringWithFormat:@"Kubernetes config (contexts: %@)", OBJoin(ctx, @", ")] details:@"~/.kube/config" mitre:@"T1552.001"];
    }

    if (OBPathExists(h(@".config/doctl/config.yaml"))) [self finding:@"medium" title:@"DigitalOcean CLI config" details:@"~/.config/doctl/config.yaml" mitre:@"T1552.001"];

    NSString *netrc = OBReadFile(h(@".netrc"));
    if (netrc && [netrc rangeOfString:@"api.heroku.com"].location != NSNotFound)
        [self finding:@"medium" title:@"Heroku credentials in .netrc" details:@"" mitre:@"T1552.001"];

    if (OBPathExists(h(@".config/gh/hosts.yml"))) [self finding:@"medium" title:@"GitHub CLI authenticated" details:@"~/.config/gh/hosts.yml" mitre:@"T1552.001"];
    if (OBPathExists(h(@".vercel/auth.json"))) [self finding:@"medium" title:@"Vercel auth token" details:@"~/.vercel/auth.json" mitre:@"T1552.001"];
    if (OBPathExists(h(@".fly/config.yml"))) [self finding:@"medium" title:@"Fly.io config" details:@"~/.fly/config.yml" mitre:@"T1552.001"];

    NSString *npmrc = OBReadFile(h(@".npmrc"));
    if (npmrc && [npmrc rangeOfString:@"//registry"].location != NSNotFound)
        [self finding:@"medium" title:@"npm registry token" details:@"~/.npmrc" mitre:@"T1552.001"];

    return 0;
}
@end
