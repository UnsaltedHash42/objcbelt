#import "../ob.h"

static NSUInteger OBCountBookmarkURLs(id node) {
    NSUInteger n = 0;
    if ([node isKindOfClass:NSDictionary.class]) {
        if ([node[@"type"] isEqualToString:@"url"]) n++;
        for (id v in [(NSDictionary *)node objectEnumerator]) n += OBCountBookmarkURLs(v);
    } else if ([node isKindOfClass:NSArray.class]) {
        for (id v in node) n += OBCountBookmarkURLs(v);
    }
    return n;
}

@interface OBBrowser : OBModule @end
@implementation OBBrowser
OB_REGISTER()
+ (NSString *)moduleName { return @"browser"; }
+ (NSString *)moduleDescription { return @"Browser history, bookmarks, saved logins (Safari, Chrome, Firefox)"; }
+ (NSString *)mitreTechniques { return @"T1217,T1539,T1552.001"; }

- (int)run {
    NSString *home = OBHome();
    NSString *(^h)(NSString *) = ^(NSString *p){ return [home stringByAppendingPathComponent:p]; };

    // Quarantine (download) history
    NSString *qdb = h(@"Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2");
    if (OBPathExists(qdb)) {
        NSString *c = OBSqlScalar(qdb, @"SELECT COUNT(*) FROM LSQuarantineEvent WHERE LSQuarantineDataURLString IS NOT NULL");
        if (c.intValue > 0) [self finding:@"info" title:[NSString stringWithFormat:@"Quarantine history: %@ download events", c] details:@"" mitre:@"T1217"];
    }

    // Safari
    NSString *safari = h(@"Library/Safari/History.db");
    if (OBPathExists(safari)) {
        NSString *c = OBSqlScalar(safari, @"SELECT COUNT(*) FROM history_items");
        if (c) {
            [self finding:@"info" title:[NSString stringWithFormat:@"Safari history: %@ URLs", c] details:@"" mitre:@"T1217"];
            NSArray *rows = OBSqlRows(safari, @"SELECT url FROM history_items ORDER BY visit_count DESC LIMIT 10");
            NSMutableArray *urls = [NSMutableArray new];
            for (NSArray *r in rows) [urls addObject:r[0]];
            if (urls.count) [self finding:@"low" title:@"Safari top visited" details:OBJoin(urls, @"; ") mitre:@"T1217"];
        }
    }

    // Chrome
    NSString *chrome = h(@"Library/Application Support/Google/Chrome");
    if (OBIsDir(chrome)) {
        NSMutableArray *profiles = [NSMutableArray new];
        for (NSString *e in OBDirEntries(chrome))
            if ([e isEqualToString:@"Default"] || [e hasPrefix:@"Profile"]) [profiles addObject:e];
        for (NSString *prof in profiles) {
            NSString *hist = [[chrome stringByAppendingPathComponent:prof] stringByAppendingPathComponent:@"History"];
            NSString *c = OBSqlScalar(hist, @"SELECT COUNT(*) FROM urls");
            if (c) [self finding:@"info" title:[NSString stringWithFormat:@"Chrome (%@): %@ URLs", prof, c] details:@"" mitre:@"T1217"];
        }

        NSString *login = [chrome stringByAppendingPathComponent:@"Default/Login Data"];
        NSString *lc = OBSqlScalar(login, @"SELECT COUNT(*) FROM logins WHERE username_value != ''");
        if (lc.intValue > 0) {
            NSArray *rows = OBSqlRows(login, @"SELECT origin_url, username_value FROM logins WHERE username_value != '' LIMIT 10");
            NSMutableArray *top = [NSMutableArray new];
            for (NSArray *r in rows) [top addObject:[NSString stringWithFormat:@"%@ %@", r[0], r[1]]];
            [self finding:@"high" title:[NSString stringWithFormat:@"Chrome saved logins (%@)", lc] details:OBJoin(top, @"; ") mitre:@"T1552.001"];
        }

        NSData *bm = [NSData dataWithContentsOfFile:[chrome stringByAppendingPathComponent:@"Default/Bookmarks"]];
        if (bm) {
            id j = [NSJSONSerialization JSONObjectWithData:bm options:0 error:nil];
            NSUInteger count = OBCountBookmarkURLs(j);
            if (count) [self finding:@"info" title:[NSString stringWithFormat:@"Chrome bookmarks: %lu", (unsigned long)count] details:@"" mitre:@"T1217"];
        }

        NSString *cookies = [chrome stringByAppendingPathComponent:@"Default/Cookies"];
        NSString *cc = OBSqlScalar(cookies, @"SELECT COUNT(*) FROM cookies");
        if (cc) [self finding:@"low" title:[NSString stringWithFormat:@"Chrome cookies: %@", cc] details:@"" mitre:@"T1539"];
    }

    // Firefox
    NSString *ff = h(@"Library/Application Support/Firefox/Profiles");
    if (OBIsDir(ff)) {
        for (NSString *prof in OBDirEntries(ff)) {
            NSString *places = [[ff stringByAppendingPathComponent:prof] stringByAppendingPathComponent:@"places.sqlite"];
            NSString *c = OBSqlScalar(places, @"SELECT COUNT(*) FROM moz_places");
            if (c) [self finding:@"info" title:[NSString stringWithFormat:@"Firefox (%@): %@ URLs", prof, c] details:@"" mitre:@"T1217"];
        }
    }

    return 0;
}
@end
