#import "../ob.h"

@interface OBShellHistory : OBModule @end
@implementation OBShellHistory
OB_REGISTER()
+ (NSString *)moduleName { return @"shell_history"; }
+ (NSString *)moduleDescription { return @"Bash, Zsh, Fish shell history and Jupyter/iPython history"; }
+ (NSString *)mitreTechniques { return @"T1552.003"; }

- (NSArray<NSString *> *)sensitiveIn:(NSString *)content {
    NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:
        @"(password|secret|token|api.key|curl.*-u|wget.*pass|mysql.*-p|ssh.*@)"
        options:NSRegularExpressionCaseInsensitive error:nil];
    NSMutableArray *hits = [NSMutableArray new];
    for (NSString *line in [content componentsSeparatedByString:@"\n"])
        if ([re numberOfMatchesInString:line options:0 range:NSMakeRange(0, line.length)] > 0) [hits addObject:line];
    if (hits.count > 5) hits = [[hits subarrayWithRange:NSMakeRange(hits.count - 5, 5)] mutableCopy];
    return hits;
}

- (int)run {
    NSString *home = OBHome();
    NSString *(^h)(NSString *) = ^(NSString *p){ return [home stringByAppendingPathComponent:p]; };

    for (NSArray *pair in @[@[@".bash_history", @"Bash"], @[@".zsh_history", @"Zsh"]]) {
        NSString *content = OBReadFile(h(pair[0]));
        if (!content) continue;
        NSUInteger lines = [[content componentsSeparatedByString:@"\n"] count];
        [self finding:@"info" title:[NSString stringWithFormat:@"%@ history: %lu commands", pair[1], (unsigned long)lines] details:[@"~/" stringByAppendingString:pair[0]] mitre:@"T1552.003"];
        NSArray *sens = [self sensitiveIn:content];
        if (sens.count) [self finding:@"high" title:[NSString stringWithFormat:@"Sensitive commands in %@ history", [pair[1] lowercaseString]] details:OBJoin(sens, @"\n") mitre:@"T1552.003"];
    }

    NSString *fish = OBReadFile(h(@".local/share/fish/fish_history"));
    if (fish) {
        NSUInteger n = 0; for (NSString *l in [fish componentsSeparatedByString:@"\n"]) if ([l hasPrefix:@"- cmd:"]) n++;
        [self finding:@"info" title:[NSString stringWithFormat:@"Fish history: %lu commands", (unsigned long)n] details:@"" mitre:@"T1552.003"];
    }

    NSString *ipy = h(@".ipython/profile_default/history.sqlite");
    if (OBPathExists(ipy)) {
        NSString *c = OBSqlScalar(ipy, @"SELECT COUNT(*) FROM history");
        if (c) [self finding:@"info" title:[NSString stringWithFormat:@"iPython history: %@ entries", c] details:@"" mitre:@"T1552.003"];
        NSArray *rows = OBSqlRows(ipy, @"SELECT source FROM history WHERE source LIKE '%password%' OR source LIKE '%secret%' OR source LIKE '%token%' LIMIT 5");
        NSMutableArray *s = [NSMutableArray new];
        for (NSArray *r in rows) [s addObject:r[0]];
        if (s.count) [self finding:@"high" title:@"Sensitive entries in iPython history" details:OBJoin(s, @"\n") mitre:@"T1552.003"];
    }

    if (OBPathExists(h(@".local/share/atuin/history.db")))
        [self finding:@"info" title:@"Atuin shell history database found" details:@"~/.local/share/atuin/history.db" mitre:@"T1552.003"];

    return 0;
}
@end
