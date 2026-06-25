#import "ob.h"
#import <IOKit/IOKitLib.h>
#import <unistd.h>

static NSString *OBHostname(void) {
    char buf[256];
    if (gethostname(buf, sizeof(buf)) == 0) return [NSString stringWithUTF8String:buf];
    return @"unknown";
}
static NSString *OBMacOSVersion(void) {
    NSString *v = OBSysctlStr("kern.osproductversion");
    if (v.length) return v;
    id pl = OBReadPlist(@"/System/Library/CoreServices/SystemVersion.plist");
    if ([pl isKindOfClass:NSDictionary.class]) return pl[@"ProductVersion"] ?: @"unknown";
    return @"unknown";
}
static NSString *OBSerial(void) {
    io_service_t plat = IOServiceGetMatchingService(
        kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice"));
    if (!plat) return @"unknown";
    CFTypeRef s = IORegistryEntryCreateCFProperty(
        plat, CFSTR("IOPlatformSerialNumber"), kCFAllocatorDefault, 0);
    IOObjectRelease(plat);
    if (s) return (__bridge_transfer NSString *)s;
    return @"unknown";
}

void OBGenerateJSONReport(NSString *path) {
    OBContext *ctx = OBContext.shared;
    int dur = (int)([NSDate timeIntervalSinceReferenceDate] - ctx.startTime);

    NSMutableString *m = [NSMutableString new];
    [m appendString:@"{\n  \"meta\": {\n"];
    [m appendFormat:@"    \"tool\": \"ObjCBelt\",\n"];
    [m appendFormat:@"    \"version\": \"%@\",\n", OBELT_VERSION];
    [m appendFormat:@"    \"hostname\": \"%@\",\n", OBJSONEscape(OBHostname())];
    [m appendFormat:@"    \"macos_version\": \"%@\",\n", OBJSONEscape(OBMacOSVersion())];
    [m appendFormat:@"    \"serial_number\": \"%@\",\n", OBJSONEscape(OBSerial())];
    [m appendFormat:@"    \"timestamp\": \"%@\",\n", OBNowISO8601()];
    [m appendFormat:@"    \"execution_time_seconds\": %d,\n", dur];
    [m appendFormat:@"    \"modules_run\": %lu,\n", (unsigned long)ctx.modulesRun];
    [m appendFormat:@"    \"total_findings\": %lu,\n", (unsigned long)ctx.totalFindings];
    [m appendFormat:@"    \"total_errors\": %lu\n", (unsigned long)ctx.totalErrors];
    [m appendString:@"  },\n  \"findings\": ["];

    NSMutableArray *fj = [NSMutableArray new];
    for (NSDictionary *f in ctx.allFindings) [fj addObject:OBDictToJSON(f)];
    [m appendString:OBJoin(fj, @",")];
    [m appendString:@"],\n  \"module_stats\": ["];

    NSMutableArray *sj = [NSMutableArray new];
    for (NSDictionary *s in ctx.moduleStats) {
        [sj addObject:[NSString stringWithFormat:
            @"{\"module\":\"%@\",\"status\":\"%@\",\"duration_seconds\":%@,"
             "\"findings\":%@,\"errors\":%@}",
            OBJSONEscape(s[@"module"]), OBJSONEscape(s[@"status"]),
            s[@"duration_seconds"], s[@"findings"], s[@"errors"]]];
    }
    [m appendString:OBJoin(sj, @",")];
    [m appendString:@"]\n}\n"];

    [m writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

static NSString *OBHTMLEscape(NSString *s) {
    NSMutableString *m = [s mutableCopy];
    [m replaceOccurrencesOfString:@"&" withString:@"&amp;" options:0 range:NSMakeRange(0, m.length)];
    [m replaceOccurrencesOfString:@"<" withString:@"&lt;" options:0 range:NSMakeRange(0, m.length)];
    [m replaceOccurrencesOfString:@">" withString:@"&gt;" options:0 range:NSMakeRange(0, m.length)];
    return m;
}

void OBGenerateHTMLReport(NSString *path) {
    OBContext *ctx = OBContext.shared;
    int dur = (int)([NSDate timeIntervalSinceReferenceDate] - ctx.startTime);

    NSMutableString *rows = [NSMutableString new];
    for (NSDictionary *f in ctx.allFindings) {
        NSString *sev = f[@"severity"];
        NSString *cls = @"info";
        if ([@[@"critical",@"high",@"medium",@"low"] containsObject:sev]) cls = sev;
        [rows appendFormat:@"<tr class=\"%@\"><td>%@</td><td>%@</td><td>%@</td></tr>",
            cls, OBHTMLEscape(f[@"module"]), sev, OBHTMLEscape(f[@"title"])];
    }

    NSDateFormatter *df = [NSDateFormatter new];
    df.dateFormat = @"yyyy-MM-dd HH:mm:ss";

    NSMutableString *h = [NSMutableString new];
    [h appendString:
     @"<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>ObjCBelt Report</title>\n"
     "<style>\n"
     "body{font-family:-apple-system,BlinkMacSystemFont,sans-serif;margin:2em;background:#1a1a2e;color:#e0e0e0}\n"
     "h1{color:#00d4ff}h2{color:#7fdbca;border-bottom:1px solid #333;padding-bottom:4px}\n"
     "table{width:100%;border-collapse:collapse;margin:1em 0}\n"
     "th{background:#16213e;color:#00d4ff;text-align:left;padding:8px}\n"
     "td{padding:6px 8px;border-bottom:1px solid #2a2a4a}\n"
     "tr.critical td{background:#3d0000;color:#ff6b6b}\n"
     "tr.high td{background:#2d1b00;color:#ffa500}\n"
     "tr.medium td{background:#2d2d00;color:#ffd700}\n"
     "tr.low td{background:#0d2d0d;color:#90ee90}\n"
     "tr.info td{color:#b0b0b0}\n"
     ".meta{background:#16213e;padding:1em;border-radius:8px;margin-bottom:1em}\n"
     ".meta span{margin-right:2em}\n"
     "</style></head><body>\n"];
    [h appendString:@"<h1>ObjCBelt Scan Report</h1>\n<div class=\"meta\">\n"];
    [h appendFormat:@"<span><b>Host:</b> %@</span>\n", OBHostname()];
    [h appendFormat:@"<span><b>macOS:</b> %@</span>\n", OBMacOSVersion()];
    [h appendFormat:@"<span><b>Date:</b> %@</span>\n", [df stringFromDate:[NSDate date]]];
    [h appendFormat:@"<span><b>Duration:</b> %ds</span>\n", dur];
    [h appendFormat:@"<span><b>Findings:</b> %lu</span>\n</div>\n", (unsigned long)ctx.totalFindings];
    [h appendString:@"<h2>Findings</h2>\n<table><tr><th>Module</th><th>Severity</th><th>Finding</th></tr>\n"];
    [h appendString:rows];
    [h appendString:@"\n</table>\n</body></html>\n"];

    [h writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

void OBPrintSummary(void) {
    OBContext *ctx = OBContext.shared;
    int dur = (int)([NSDate timeIntervalSinceReferenceDate] - ctx.startTime);
    const char *bold = ctx.color ? "\033[1m" : "";
    const char *cyan = ctx.color ? "\033[36m" : "";
    const char *yellow = ctx.color ? "\033[33m" : "";
    const char *nc = ctx.color ? "\033[0m" : "";

    printf("\n%s========================================%s\n", bold, nc);
    printf("%s  ObjCBelt v%s — Scan Complete%s\n", cyan, OBELT_VERSION.UTF8String, nc);
    printf("%s========================================%s\n", bold, nc);
    printf("  Host:       %s\n", OBHostname().UTF8String);
    printf("  macOS:      %s\n", OBMacOSVersion().UTF8String);
    printf("  Duration:   %ds\n", dur);
    printf("  Modules:    %lu run\n", (unsigned long)ctx.modulesRun);
    printf("  Findings:   %lu total\n", (unsigned long)ctx.totalFindings);
    printf("  Errors:     %lu\n", (unsigned long)ctx.totalErrors);
    printf("  Output:     %s\n", ctx.outputDir.UTF8String);

    NSUInteger risk = ctx.totalFindings;
    const char *level = "Low";
    if (risk > 60) level = "Critical";
    else if (risk > 30) level = "High";
    else if (risk > 10) level = "Medium";
    printf("  Risk Level: %s%s%s (%lu findings)\n", yellow, level, nc, (unsigned long)risk);
    printf("%s========================================%s\n\n", bold, nc);
}

void OBRunDiff(NSString *baseline, NSString *current) {
    OBContext *ctx = OBContext.shared;
    const char *bold = ctx.color ? "\033[1m" : "";
    const char *red = ctx.color ? "\033[31m" : "";
    const char *green = ctx.color ? "\033[32m" : "";
    const char *nc = ctx.color ? "\033[0m" : "";

    NSData *bd = [NSData dataWithContentsOfFile:baseline];
    if (!bd) { printf("%s[!] Baseline file not found: %s%s\n", red, baseline.UTF8String, nc); return; }
    NSData *cd = [NSData dataWithContentsOfFile:current];
    id bj = [NSJSONSerialization JSONObjectWithData:bd options:0 error:nil];
    id cj = [NSJSONSerialization JSONObjectWithData:cd options:0 error:nil];

    NSMutableSet *bset = [NSMutableSet new], *cset = [NSMutableSet new];
    for (NSDictionary *f in [bj objectForKey:@"findings"]) if (f[@"title"]) [bset addObject:f[@"title"]];
    for (NSDictionary *f in [cj objectForKey:@"findings"]) if (f[@"title"]) [cset addObject:f[@"title"]];

    NSMutableSet *added = [cset mutableCopy]; [added minusSet:bset];
    NSMutableSet *removed = [bset mutableCopy]; [removed minusSet:cset];

    printf("\n%s=== Diff: Current vs Baseline ===%s\n", bold, nc);
    if (added.count) {
        printf("\n  %sNEW findings:%s\n", red, nc);
        for (NSString *t in [[added allObjects] sortedArrayUsingSelector:@selector(compare:)])
            printf("    + %s\n", t.UTF8String);
    }
    if (removed.count) {
        printf("\n  %sREMOVED findings:%s\n", green, nc);
        for (NSString *t in [[removed allObjects] sortedArrayUsingSelector:@selector(compare:)])
            printf("    - %s\n", t.UTF8String);
    }
    if (!added.count && !removed.count) printf("  No changes detected.\n");
}
