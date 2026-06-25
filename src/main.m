#import "ob.h"

static NSArray<NSString *> *kModuleOrder(void) {
    return @[
        @"system_info", @"security_posture", @"security_tools", @"tcc_permissions",
        @"local_users", @"credentials", @"cloud", @"persistence", @"network",
        @"installed_apps", @"developer_tools", @"browser", @"shell_history",
        @"slack_data", @"user_activity", @"usb_devices", @"icloud", @"mdm_domain",
    ];
}

static void printBanner(void) {
    if (OBContext.shared.quiet) return;
    if (OBContext.shared.color) printf("\033[36m");
    printf(
" ██████╗ ██████╗      ██╗ ██████╗██████╗ ███████╗██╗  ████████╗\n"
"██╔═══██╗██╔══██╗     ██║██╔════╝██╔══██╗██╔════╝██║  ╚══██╔══╝\n"
"██║   ██║██████╔╝     ██║██║     ██████╔╝█████╗  ██║     ██║\n"
"██║   ██║██╔══██╗██   ██║██║     ██╔══██╗██╔══╝  ██║     ██║\n"
"╚██████╔╝██████╔╝╚█████╔╝╚██████╗██████╔╝███████╗███████╗██║\n"
" ╚═════╝ ╚═════╝  ╚════╝  ╚═════╝╚═════╝ ╚══════╝╚══════╝╚═╝\n"
"        macOS recon · lowest-level APIs · zero subprocesses · v1.0\n");
    if (OBContext.shared.color) printf("\033[0m\n");
}

static void showHelp(void) {
    printBanner();
    printf(
"USAGE\n"
"  objcbelt [OPTIONS] [MODULE ...]\n\n"
"OPTIONS\n"
"  -h, --help           Show this help\n"
"  --version            Show version\n"
"  --list-modules       List available modules\n"
"  --quiet              Suppress console output (logs still saved)\n"
"  --no-color           Disable ANSI color codes\n"
"  --privileged         Enable checks needing elevated reads (keychain certs, sudoers)\n"
"  --json               Generate consolidated JSON report\n"
"  --html               Generate HTML report\n"
"  --mitre              Annotate findings with MITRE ATT&CK technique IDs\n"
"  --diff <file>        Compare against a baseline JSON report\n"
"  --output-dir <dir>   Custom output directory\n\n"
"MODULES\n"
"  If no modules specified, all run. Specify one or more by name.\n");
}

static void listModules(void) {
    printf("Available ObjCBelt modules:\n\n");
    for (NSString *name in kModuleOrder()) {
        Class c = OBModuleClassNamed(name);
        if (c) printf("  %-20s %s\n", name.UTF8String, [c moduleDescription].UTF8String);
    }
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        OBContext *ctx = OBContext.shared;
        ctx.startTime = [NSDate timeIntervalSinceReferenceDate];

        NSMutableArray<NSString *> *selected = [NSMutableArray new];
        NSString *diffBaseline = nil;
        NSString *outputDir = [NSString stringWithFormat:@"objcbelt_results_%@",
            [^{
                NSDateFormatter *f = [NSDateFormatter new];
                f.dateFormat = @"yyyyMMdd_HHmmss";
                return [f stringFromDate:[NSDate date]];
            }() copy]];

        for (int i = 1; i < argc; i++) {
            NSString *a = [NSString stringWithUTF8String:argv[i]];
            if ([a isEqualToString:@"-h"] || [a isEqualToString:@"--help"]) { showHelp(); return 0; }
            else if ([a isEqualToString:@"--version"]) { printf("ObjCBelt v%s\n", OBELT_VERSION.UTF8String); return 0; }
            else if ([a isEqualToString:@"--list-modules"]) { listModules(); return 0; }
            else if ([a isEqualToString:@"--quiet"]) ctx.quiet = YES;
            else if ([a isEqualToString:@"--no-color"]) ctx.color = NO;
            else if ([a isEqualToString:@"--privileged"]) ctx.privileged = YES;
            else if ([a isEqualToString:@"--json"]) ctx.json = YES;
            else if ([a isEqualToString:@"--html"]) ctx.html = YES;
            else if ([a isEqualToString:@"--mitre"]) ctx.mitre = YES;
            else if ([a isEqualToString:@"--diff"]) {
                if (++i < argc) { diffBaseline = [NSString stringWithUTF8String:argv[i]]; ctx.json = YES; }
            }
            else if ([a isEqualToString:@"--output-dir"]) {
                if (++i < argc) outputDir = [NSString stringWithUTF8String:argv[i]];
            }
            else if ([a hasPrefix:@"-"]) {
                fprintf(stderr, "Unknown option: %s\n", a.UTF8String); return 1;
            }
            else {
                if (OBModuleClassNamed(a)) [selected addObject:a];
                else { fprintf(stderr, "Unknown module: %s (use --list-modules)\n", a.UTF8String); return 1; }
            }
        }

        ctx.outputDir = outputDir;
        ctx.logDir = [outputDir stringByAppendingPathComponent:@"logs"];
        [[NSFileManager defaultManager] createDirectoryAtPath:ctx.logDir
            withIntermediateDirectories:YES attributes:nil error:nil];

        printBanner();
        if (!ctx.quiet) {
            NSDateFormatter *df = [NSDateFormatter new];
            df.dateFormat = @"yyyy-MM-dd HH:mm:ss";
            const char *g = ctx.color ? "\033[32m" : "", *nc = ctx.color ? "\033[0m" : "";
            printf("%s[+] ObjCBelt v%s — %s%s\n", g, OBELT_VERSION.UTF8String,
                   [df stringFromDate:[NSDate date]].UTF8String, nc);
            printf("%s[+] Output: %s%s\n\n", g, outputDir.UTF8String, nc);
        }

        NSArray<NSString *> *toRun = selected.count ? selected : kModuleOrder();
        for (NSString *name in toRun) {
            Class c = OBModuleClassNamed(name);
            if (c) OBRunModule(c);
        }

        if (ctx.json) {
            NSString *jf = [outputDir stringByAppendingPathComponent:@"report.json"];
            OBGenerateJSONReport(jf);
            if (!ctx.quiet) printf("\n%s[+] JSON report: %s%s\n",
                ctx.color ? "\033[32m" : "", jf.UTF8String, ctx.color ? "\033[0m" : "");
        }
        if (ctx.html) {
            NSString *hf = [outputDir stringByAppendingPathComponent:@"report.html"];
            OBGenerateHTMLReport(hf);
            if (!ctx.quiet) printf("%s[+] HTML report: %s%s\n",
                ctx.color ? "\033[32m" : "", hf.UTF8String, ctx.color ? "\033[0m" : "");
        }
        if (ctx.mitre) OBPrintMitreSummary();
        if (diffBaseline)
            OBRunDiff(diffBaseline, [outputDir stringByAppendingPathComponent:@"report.json"]);

        OBPrintSummary();
    }
    return 0;
}
