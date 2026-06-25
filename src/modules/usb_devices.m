#import "../ob.h"
#import <IOKit/IOKitLib.h>
#import <sys/mount.h>

static id OBIOProp(io_registry_entry_t e, NSString *key) {
    CFTypeRef v = IORegistryEntryCreateCFProperty(e, (__bridge CFStringRef)key, kCFAllocatorDefault, 0);
    return v ? (__bridge_transfer id)v : nil;
}

@interface OBUSBDevices : OBModule @end
@implementation OBUSBDevices
OB_REGISTER()
+ (NSString *)moduleName { return @"usb_devices"; }
+ (NSString *)moduleDescription { return @"USB devices, external drives, mounted volumes"; }
+ (NSString *)mitreTechniques { return @"T1082,T1005"; }

- (int)run {
    // USB devices (IOKit), skipping Apple vendor 0x05ac
    NSMutableArray *usb = [NSMutableArray new];
    for (NSString *cls in @[@"IOUSBHostDevice", @"IOUSBDevice"]) {
        io_iterator_t it = 0;
        if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching(cls.UTF8String), &it) != KERN_SUCCESS) continue;
        io_object_t obj;
        while ((obj = IOIteratorNext(it))) {
            id vid = OBIOProp(obj, @"idVendor");
            if ([vid intValue] != 0x05ac) {
                NSString *vendor = OBIOProp(obj, @"USB Vendor Name") ?: @"?";
                NSString *product = OBIOProp(obj, @"USB Product Name") ?: @"?";
                NSString *serial = OBIOProp(obj, @"kUSBSerialNumberString") ?: @"";
                [usb addObject:[NSString stringWithFormat:@"%@ %@ (VID:0x%04x PID:0x%04x) %@",
                                vendor, product, [vid intValue], [OBIOProp(obj, @"idProduct") intValue], serial]];
            }
            IOObjectRelease(obj);
        }
        IOObjectRelease(it);
        if (usb.count) break;
    }
    if (usb.count) [self finding:@"info" title:[NSString stringWithFormat:@"USB devices detected (%lu non-Apple)", (unsigned long)usb.count] details:OBJoin(usb, @"\n") mitre:@"T1082"];

    // External volumes via getfsstat
    int n = getfsstat(NULL, 0, MNT_NOWAIT);
    if (n > 0) {
        struct statfs *m = calloc(n, sizeof(struct statfs));
        n = getfsstat(m, n * (int)sizeof(struct statfs), MNT_NOWAIT);
        NSMutableArray *vols = [NSMutableArray new];
        for (int i = 0; i < n; i++) {
            NSString *on = [NSString stringWithUTF8String:m[i].f_mntonname];
            if ([on hasPrefix:@"/Volumes/"])
                [vols addObject:[NSString stringWithFormat:@"%s on %@", m[i].f_mntfromname, on]];
        }
        free(m);
        if (vols.count) [self finding:@"info" title:@"External volumes mounted" details:OBJoin(vols, @"\n") mitre:@"T1005"];
    }

    // Whole disks via IOKit IOMedia
    io_iterator_t it = 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("IOMedia"), &it) == KERN_SUCCESS) {
        NSMutableArray *disks = [NSMutableArray new];
        io_object_t obj;
        while ((obj = IOIteratorNext(it))) {
            id whole = OBIOProp(obj, @"Whole");
            id bsd = OBIOProp(obj, @"BSD Name");
            if ([whole boolValue] && bsd) [disks addObject:bsd];
            IOObjectRelease(obj);
        }
        IOObjectRelease(it);
        if (disks.count) [self info:[NSString stringWithFormat:@"Whole disks: %@", OBJoin(disks, @", ")]];
    }

    // Thunderbolt devices
    io_iterator_t tb = 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("IOThunderboltPort"), &tb) == KERN_SUCCESS) {
        NSMutableArray *names = [NSMutableArray new];
        io_object_t obj;
        while ((obj = IOIteratorNext(tb)) && names.count < 10) {
            id dn = OBIOProp(obj, @"Device Name") ?: OBIOProp(obj, @"Vendor Name");
            if (dn) [names addObject:[dn description]];
            IOObjectRelease(obj);
        }
        IOObjectRelease(tb);
        if (names.count) [self finding:@"info" title:@"Thunderbolt devices" details:OBJoin(names, @", ") mitre:@"T1082"];
    }

    return 0;
}
@end
