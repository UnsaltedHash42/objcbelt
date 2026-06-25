#import "ob.h"
#import <sqlite3.h>
#import <libproc.h>
#import <pwd.h>
#import <sys/stat.h>
#import <sys/sysctl.h>

// ANSI colors
#define C_GREEN  (OBContext.shared.color ? "\033[32m" : "")
#define C_YELLOW (OBContext.shared.color ? "\033[33m" : "")
#define C_RED    (OBContext.shared.color ? "\033[31m" : "")
#define C_CYAN   (OBContext.shared.color ? "\033[36m" : "")
#define C_BOLD   (OBContext.shared.color ? "\033[1m"  : "")
#define C_NC     (OBContext.shared.color ? "\033[0m"  : "")

#pragma mark - Registry

static NSMutableDictionary<NSString *, Class> *gModules;
static NSMutableArray<Class> *gOrder;

void OBRegisterModule(Class cls) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        gModules = [NSMutableDictionary new];
        gOrder = [NSMutableArray new];
    });
    NSString *n = [cls moduleName];
    if (n.length && !gModules[n]) {
        gModules[n] = cls;
        [gOrder addObject:cls];
    }
}
Class OBModuleClassNamed(NSString *name) { return gModules[name]; }
NSArray<Class> *OBRegisteredModules(void) { return gOrder ?: @[]; }

#pragma mark - Module base

@implementation OBModule
+ (NSString *)moduleName { return @""; }
+ (NSString *)moduleDescription { return @""; }
+ (NSString *)mitreTechniques { return @""; }
- (int)run { return 0; }
- (void)finding:(NSString *)severity title:(NSString *)title
        details:(NSString *)details mitre:(NSString *)mitre {
    [OBContext.shared emitFinding:[[self class] moduleName] severity:severity
                            title:title details:details mitre:mitre];
}
- (void)info:(NSString *)message {
    [OBContext.shared emitInfo:[[self class] moduleName] message:message];
}
- (void)header:(NSString *)title {
    [OBContext.shared emitHeader:[[self class] moduleName] title:title];
}
- (void)error:(NSString *)message {
    [OBContext.shared emitError:[[self class] moduleName] message:message];
}
@end

#pragma mark - Severity

int OBSeverityScore(NSString *sev) {
    if ([sev isEqualToString:@"critical"]) return 10;
    if ([sev isEqualToString:@"high"])     return 7;
    if ([sev isEqualToString:@"medium"])   return 4;
    if ([sev isEqualToString:@"low"])      return 2;
    return 0;
}

#pragma mark - Context

@interface OBContext () {
    NSMutableArray *_allFindings;
    NSMutableArray *_moduleStats;
    NSMutableArray *_curModuleFindings;
}
@end

@implementation OBContext

+ (instancetype)shared {
    static OBContext *s;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ s = [OBContext new]; });
    return s;
}

- (instancetype)init {
    if ((self = [super init])) {
        _color = YES;
        _allFindings = [NSMutableArray new];
        _moduleStats = [NSMutableArray new];
        _curModuleFindings = [NSMutableArray new];
    }
    return self;
}
- (NSArray *)allFindings { return _allFindings; }
- (NSArray *)moduleStats { return _moduleStats; }

- (NSString *)logPath:(NSString *)module ext:(NSString *)ext {
    return [self.logDir stringByAppendingPathComponent:
            [NSString stringWithFormat:@"%@.%@", module, ext]];
}

- (void)appendLine:(NSString *)line toFile:(NSString *)path {
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
    if (!fh) {
        [[NSFileManager defaultManager] createFileAtPath:path contents:nil attributes:nil];
        fh = [NSFileHandle fileHandleForWritingAtPath:path];
    }
    [fh seekToEndOfFile];
    [fh writeData:[[line stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding]];
    [fh closeFile];
}

- (void)beginModule:(NSString *)name desc:(NSString *)desc {
    self.curFindings = 0;
    self.curErrors = 0;
    [_curModuleFindings removeAllObjects];
    // init log files
    [@"" writeToFile:[self logPath:name ext:@"log"] atomically:YES
            encoding:NSUTF8StringEncoding error:nil];
    if (self.json)
        [@"" writeToFile:[self logPath:name ext:@"json"] atomically:YES
                encoding:NSUTF8StringEncoding error:nil];
    [self emitHeader:name title:desc];
}

- (void)endModule:(NSString *)name status:(NSString *)status duration:(int)secs {
    self.totalFindings += self.curFindings;
    self.totalErrors += self.curErrors;
    [_moduleStats addObject:@{
        @"module": name, @"status": status,
        @"duration_seconds": @(secs),
        @"findings": @(self.curFindings), @"errors": @(self.curErrors)
    }];
    [_allFindings addObjectsFromArray:_curModuleFindings];
    if (!self.quiet)
        printf("%s  [%s] %lu findings in %ds%s\n", C_CYAN,
               status.UTF8String, (unsigned long)self.curFindings, secs, C_NC);
}

- (void)emitFinding:(NSString *)module severity:(NSString *)sev
              title:(NSString *)title details:(NSString *)details mitre:(NSString *)mitre {
    self.curFindings++;
    const char *sevColor = C_GREEN;
    if ([sev isEqualToString:@"critical"] || [sev isEqualToString:@"high"]) sevColor = C_RED;
    else if ([sev isEqualToString:@"medium"]) sevColor = C_YELLOW;

    if (!self.quiet) {
        NSString *suffix = @"";
        if (self.mitre && mitre.length)
            suffix = [NSString stringWithFormat:@" %s[%s]%s", C_CYAN, mitre.UTF8String, C_NC];
        printf("%s[%s]%s %s%s\n", sevColor, sev.UTF8String, C_NC, title.UTF8String, suffix.UTF8String);
        if (details.length) printf("    %s\n", details.UTF8String);
    }
    NSString *logfile = [self logPath:module ext:@"log"];
    [self appendLine:[NSString stringWithFormat:@"[%@] %@", sev, title] toFile:logfile];
    if (details.length)
        [self appendLine:[NSString stringWithFormat:@"    %@", details] toFile:logfile];

    NSDictionary *entry = @{
        @"module": module ?: @"",
        @"timestamp": OBNowISO8601(),
        @"severity": sev ?: @"info",
        @"score": @(OBSeverityScore(sev)),
        @"title": title ?: @"",
        @"details": details ?: @"",
        @"mitre_technique": mitre ?: @""
    };
    [_curModuleFindings addObject:entry];
    if (self.json) {
        [self appendLine:OBDictToJSON(entry) toFile:[self logPath:module ext:@"json"]];
    }
}

- (void)emitInfo:(NSString *)module message:(NSString *)msg {
    if (!self.quiet) printf("%s[+]%s %s\n", C_GREEN, C_NC, msg.UTF8String);
    [self appendLine:[NSString stringWithFormat:@"[+] %@", msg]
              toFile:[self logPath:module ext:@"log"]];
}

- (void)emitHeader:(NSString *)module title:(NSString *)title {
    if (!self.quiet) printf("\n%s=== %s ===%s\n", C_BOLD, title.UTF8String, C_NC);
    [self appendLine:[NSString stringWithFormat:@"=== %@ ===", title]
              toFile:[self logPath:module ext:@"log"]];
}

- (void)emitError:(NSString *)module message:(NSString *)msg {
    self.curErrors++;
    if (!self.quiet) printf("%s[!] %s%s\n", C_RED, msg.UTF8String, C_NC);
    [self appendLine:[NSString stringWithFormat:@"[!] ERROR: %@", msg]
              toFile:[self logPath:module ext:@"log"]];
}
@end

#pragma mark - Runner

void OBRunModule(Class cls) {
    OBContext *ctx = OBContext.shared;
    NSString *name = [cls moduleName];
    [ctx beginModule:name desc:[cls moduleDescription]];
    NSTimeInterval t0 = [NSDate timeIntervalSinceReferenceDate];

    OBModule *m = [cls new];
    int rc = [m run];

    int dur = (int)([NSDate timeIntervalSinceReferenceDate] - t0);
    NSString *status = @"success";
    if (rc == 2) status = @"skipped";
    else if (rc != 0 || ctx.curErrors > 0) status = @"partial";
    [ctx endModule:name status:status duration:dur];
    ctx.modulesRun++;
}

#pragma mark - Helpers

NSString *OBHome(void) {
    struct passwd *pw = getpwuid(getuid());
    if (pw && pw->pw_dir) return [NSString stringWithUTF8String:pw->pw_dir];
    return NSHomeDirectory();
}
NSString *OBUser(void) {
    struct passwd *pw = getpwuid(getuid());
    if (pw && pw->pw_name) return [NSString stringWithUTF8String:pw->pw_name];
    return NSUserName();
}
BOOL OBPathExists(NSString *path) {
    struct stat st; return path && stat(path.fileSystemRepresentation, &st) == 0;
}
BOOL OBIsDir(NSString *path) {
    struct stat st;
    return path && stat(path.fileSystemRepresentation, &st) == 0 && S_ISDIR(st.st_mode);
}
BOOL OBIsDirNoSymlink(NSString *path) {
    struct stat st;
    return path && lstat(path.fileSystemRepresentation, &st) == 0 && S_ISDIR(st.st_mode);
}
NSString *OBReadFile(NSString *path) {
    if (!path) return nil;
    return [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
}
NSArray<NSString *> *OBReadLines(NSString *path) {
    NSString *s = OBReadFile(path);
    if (!s) return nil;
    NSMutableArray *out = [[s componentsSeparatedByString:@"\n"] mutableCopy];
    if (out.count && [out.lastObject isEqualToString:@""]) [out removeLastObject];
    return out;
}
id OBReadPlist(NSString *path) {
    NSData *d = [NSData dataWithContentsOfFile:path];
    if (!d) return nil;
    return [NSPropertyListSerialization propertyListWithData:d options:0 format:NULL error:nil];
}
id OBPref(NSString *key, NSString *appID) {
    CFTypeRef v = CFPreferencesCopyAppValue((__bridge CFStringRef)key,
                                            (__bridge CFStringRef)appID);
    return v ? (__bridge_transfer id)v : nil;
}
NSString *OBSysctlStr(const char *name) {
    size_t len = 0;
    if (sysctlbyname(name, NULL, &len, NULL, 0) != 0 || len == 0) return nil;
    char *buf = malloc(len);
    if (sysctlbyname(name, buf, &len, NULL, 0) != 0) { free(buf); return nil; }
    NSString *s = [NSString stringWithUTF8String:buf];
    free(buf);
    return s;
}
BOOL OBPruneDir(NSString *name) {
    static NSSet *prune;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        prune = [NSSet setWithArray:@[@"Library", @"node_modules", @".git", @".Trash",
            @".cache", @".npm", @".cocoapods", @".cargo", @".rustup", @".vscode",
            @"Pictures", @"Movies", @"Music", @"Applications"]];
    });
    return [prune containsObject:name];
}
NSArray<NSString *> *OBDirEntries(NSString *path) {
    NSArray *e = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:path error:nil];
    return e ?: @[];
}
NSString *OBJoin(NSArray<NSString *> *items, NSString *sep) {
    return [items componentsJoinedByString:sep];
}

#pragma mark - sqlite (read-only, immutable URI — no copy, no locks)

static sqlite3 *OBSqlOpen(NSString *db) {
    if (!OBPathExists(db)) return nil;
    NSString *enc = [db stringByAddingPercentEncodingWithAllowedCharacters:
                     [NSCharacterSet URLPathAllowedCharacterSet]];
    NSString *uri = [NSString stringWithFormat:@"file:%@?immutable=1", enc];
    sqlite3 *h = NULL;
    if (sqlite3_open_v2(uri.UTF8String, &h,
                        SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, NULL) != SQLITE_OK) {
        if (h) sqlite3_close(h);
        return nil;
    }
    return h;
}
NSString *OBSqlScalar(NSString *db, NSString *sql) {
    sqlite3 *h = OBSqlOpen(db);
    if (!h) return nil;
    sqlite3_stmt *st = NULL;
    NSString *out = nil;
    if (sqlite3_prepare_v2(h, sql.UTF8String, -1, &st, NULL) == SQLITE_OK) {
        if (sqlite3_step(st) == SQLITE_ROW) {
            const unsigned char *c = sqlite3_column_text(st, 0);
            if (c) out = [NSString stringWithUTF8String:(const char *)c];
        }
    }
    if (st) sqlite3_finalize(st);
    sqlite3_close(h);
    return out;
}
NSArray<NSArray<NSString *> *> *OBSqlRows(NSString *db, NSString *sql) {
    sqlite3 *h = OBSqlOpen(db);
    if (!h) return nil;
    sqlite3_stmt *st = NULL;
    NSMutableArray *rows = [NSMutableArray new];
    if (sqlite3_prepare_v2(h, sql.UTF8String, -1, &st, NULL) == SQLITE_OK) {
        int ncol = sqlite3_column_count(st);
        while (sqlite3_step(st) == SQLITE_ROW) {
            NSMutableArray *r = [NSMutableArray new];
            for (int i = 0; i < ncol; i++) {
                const unsigned char *c = sqlite3_column_text(st, i);
                [r addObject:c ? [NSString stringWithUTF8String:(const char *)c] : @""];
            }
            [rows addObject:r];
        }
    }
    if (st) sqlite3_finalize(st);
    sqlite3_close(h);
    return rows;
}
BOOL OBSqlTableExists(NSString *db, NSString *table) {
    NSString *q = [NSString stringWithFormat:
        @"SELECT name FROM sqlite_master WHERE type='table' AND name='%@'", table];
    return OBSqlScalar(db, q) != nil;
}

#pragma mark - libproc

BOOL OBProcRunning(NSString *nameSubstring) {
    int n = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
    if (n <= 0) return NO;
    int cap = n + 64;
    pid_t *pids = calloc(cap, sizeof(pid_t));
    n = proc_listpids(PROC_ALL_PIDS, 0, pids, cap * (int)sizeof(pid_t));
    int count = n / (int)sizeof(pid_t);
    BOOL found = NO;
    char name[2 * MAXCOMLEN + 1];
    for (int i = 0; i < count && !found; i++) {
        if (pids[i] == 0) continue;
        if (proc_name(pids[i], name, sizeof(name)) > 0) {
            NSString *pn = [NSString stringWithUTF8String:name];
            if ([pn rangeOfString:nameSubstring options:NSCaseInsensitiveSearch].location != NSNotFound)
                found = YES;
        }
    }
    free(pids);
    return found;
}
