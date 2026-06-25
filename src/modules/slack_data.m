#import "../ob.h"

@interface OBSlackData : OBModule @end
@implementation OBSlackData
OB_REGISTER()
+ (NSString *)moduleName { return @"slack_data"; }
+ (NSString *)moduleDescription { return @"Slack workspaces, downloads, cookies"; }
+ (NSString *)mitreTechniques { return @"T1539,T1119"; }

- (int)run {
    NSString *home = OBHome();
    NSString *slack = [home stringByAppendingPathComponent:@"Library/Application Support/Slack"];
    if (!OBIsDir(slack)) { [self info:@"Slack not installed"]; return 0; }

    [self finding:@"info" title:@"Slack installation found" details:slack mitre:@"T1119"];

    NSData *ws = [NSData dataWithContentsOfFile:[slack stringByAppendingPathComponent:@"storage/slack-workspaces"]];
    if (ws) {
        id j = [NSJSONSerialization JSONObjectWithData:ws options:0 error:nil];
        NSMutableArray *teams = [NSMutableArray new];
        if ([j isKindOfClass:NSDictionary.class])
            for (id k in j) { id name = j[k][@"team_name"]; if ([name isKindOfClass:NSString.class]) [teams addObject:name]; }
        if (teams.count) [self finding:@"medium" title:@"Slack workspaces" details:OBJoin(teams, @", ") mitre:@"T1119"];
    }

    NSString *cookies = [slack stringByAppendingPathComponent:@"Cookies"];
    NSString *cc = OBSqlScalar(cookies, @"SELECT COUNT(*) FROM cookies");
    if (cc.intValue > 0)
        [self finding:@"high" title:[NSString stringWithFormat:@"Slack cookies database (%@ cookies)", cc] details:@"Session hijacking possible if extracted" mitre:@"T1539"];

    if (OBIsDir([home stringByAppendingPathComponent:@"Library/Application Support/Microsoft Teams"]))
        [self finding:@"info" title:@"Microsoft Teams data found" details:@"" mitre:@"T1119"];
    if (OBIsDir([home stringByAppendingPathComponent:@"Library/Application Support/discord"]))
        [self finding:@"info" title:@"Discord data found" details:@"" mitre:@"T1119"];

    return 0;
}
@end
