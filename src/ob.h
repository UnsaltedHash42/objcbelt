// ObjCBelt — macOS reconnaissance for purple-team engagements.
// Native Objective-C port of BashBelt using the lowest-level APIs available
// (POSIX syscalls, IOKit, SystemConfiguration, libproc, libsqlite3) — no subprocesses.
#import <Foundation/Foundation.h>

#define OBELT_VERSION @"1.0"

// --- Module base class -------------------------------------------------------
@interface OBModule : NSObject
+ (NSString *)moduleName;
+ (NSString *)moduleDescription;
+ (NSString *)mitreTechniques;
- (int)run;  // 0 = success, 1 = partial, 2 = skipped

- (void)finding:(NSString *)severity title:(NSString *)title
        details:(NSString *)details mitre:(NSString *)mitre;
- (void)info:(NSString *)message;
- (void)header:(NSString *)title;
- (void)error:(NSString *)message;
@end

// --- Registry ----------------------------------------------------------------
void OBRegisterModule(Class cls);
Class OBModuleClassNamed(NSString *name);
NSArray<Class> *OBRegisteredModules(void);
#define OB_REGISTER() + (void)load { OBRegisterModule(self); }

// --- Run context (singleton) -------------------------------------------------
@interface OBContext : NSObject
@property (nonatomic) BOOL quiet;
@property (nonatomic) BOOL json;
@property (nonatomic) BOOL html;
@property (nonatomic) BOOL mitre;
@property (nonatomic) BOOL color;
@property (nonatomic) BOOL privileged;
@property (nonatomic, copy) NSString *outputDir;
@property (nonatomic, copy) NSString *logDir;

@property (nonatomic) NSUInteger modulesRun;
@property (nonatomic) NSUInteger totalFindings;
@property (nonatomic) NSUInteger totalErrors;
@property (nonatomic, readonly) NSArray *allFindings;     // array of NSDictionary
@property (nonatomic, readonly) NSArray *moduleStats;     // array of NSDictionary
@property (nonatomic) NSTimeInterval startTime;

+ (instancetype)shared;

- (void)beginModule:(NSString *)name desc:(NSString *)desc;
- (void)endModule:(NSString *)name status:(NSString *)status duration:(int)secs;

- (void)emitFinding:(NSString *)module severity:(NSString *)sev
              title:(NSString *)title details:(NSString *)details mitre:(NSString *)mitre;
- (void)emitInfo:(NSString *)module message:(NSString *)msg;
- (void)emitHeader:(NSString *)module title:(NSString *)title;
- (void)emitError:(NSString *)module message:(NSString *)msg;

// per-module counters (reset by beginModule)
@property (nonatomic) NSUInteger curFindings;
@property (nonatomic) NSUInteger curErrors;
@end

int OBSeverityScore(NSString *sev);
void OBRunModule(Class cls);

// --- MITRE -------------------------------------------------------------------
NSString *OBMitreTechniqueName(NSString *tid);
NSString *OBMitreTactic(NSString *tid);
void OBPrintMitreSummary(void);

// --- Reports -----------------------------------------------------------------
void OBGenerateJSONReport(NSString *path);
void OBGenerateHTMLReport(NSString *path);
void OBPrintSummary(void);
void OBRunDiff(NSString *baseline, NSString *current);

// --- Low-level helpers -------------------------------------------------------
NSString *OBHome(void);
NSString *OBUser(void);
BOOL OBPathExists(NSString *path);
BOOL OBIsDir(NSString *path);
BOOL OBIsDirNoSymlink(NSString *path);  // lstat — does not follow symlinks (avoids walk cycles)
BOOL OBPruneDir(NSString *name);        // huge dirs to skip during recursive file searches
NSString *OBReadFile(NSString *path);
NSArray<NSString *> *OBReadLines(NSString *path);
id OBReadPlist(NSString *path);
id OBPref(NSString *key, NSString *appID);          // CFPreferencesCopyAppValue
NSString *OBSysctlStr(const char *name);
NSArray<NSString *> *OBDirEntries(NSString *path);  // names, excluding . ..

// libsqlite3, read-only immutable open (no copy)
NSString *OBSqlScalar(NSString *db, NSString *sql);
NSArray<NSArray<NSString *> *> *OBSqlRows(NSString *db, NSString *sql);
BOOL OBSqlTableExists(NSString *db, NSString *table);

// libproc
BOOL OBProcRunning(NSString *nameSubstring);

// joins / escaping
NSString *OBJoin(NSArray<NSString *> *items, NSString *sep);
NSString *OBJSONEscape(NSString *s);
NSString *OBDictToJSON(NSDictionary *d);   // single-line object, ordered for findings
NSString *OBNowISO8601(void);              // UTC, e.g. 2026-06-25T14:30:00Z
