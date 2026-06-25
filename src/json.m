#import "ob.h"

NSString *OBJSONEscape(NSString *s) {
    if (!s) return @"";
    NSMutableString *m = [s mutableCopy];
    [m replaceOccurrencesOfString:@"\\" withString:@"\\\\"
                          options:0 range:NSMakeRange(0, m.length)];
    [m replaceOccurrencesOfString:@"\"" withString:@"\\\""
                          options:0 range:NSMakeRange(0, m.length)];
    [m replaceOccurrencesOfString:@"\n" withString:@"\\n"
                          options:0 range:NSMakeRange(0, m.length)];
    [m replaceOccurrencesOfString:@"\r" withString:@"\\r"
                          options:0 range:NSMakeRange(0, m.length)];
    [m replaceOccurrencesOfString:@"\t" withString:@"\\t"
                          options:0 range:NSMakeRange(0, m.length)];
    return m;
}

// Single-line finding object with stable key order matching BashBelt.
NSString *OBDictToJSON(NSDictionary *d) {
    return [NSString stringWithFormat:
        @"{\"module\":\"%@\",\"timestamp\":\"%@\",\"severity\":\"%@\",\"score\":%@,"
         "\"title\":\"%@\",\"details\":\"%@\",\"mitre_technique\":\"%@\"}",
        OBJSONEscape(d[@"module"]), OBJSONEscape(d[@"timestamp"]),
        OBJSONEscape(d[@"severity"]), d[@"score"],
        OBJSONEscape(d[@"title"]), OBJSONEscape(d[@"details"]),
        OBJSONEscape(d[@"mitre_technique"])];
}

NSString *OBNowISO8601(void) {
    static NSDateFormatter *f;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        f = [NSDateFormatter new];
        f.dateFormat = @"yyyy-MM-dd'T'HH:mm:ss'Z'";
        f.timeZone = [NSTimeZone timeZoneWithAbbreviation:@"UTC"];
        f.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
    });
    return [f stringFromDate:[NSDate date]];
}
