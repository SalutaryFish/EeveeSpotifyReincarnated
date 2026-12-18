// Keeps Spotify's device ID with the app's data, so a reinstall does not make Spotify a new device.
//
// SPTInitializeDeviceID (SpotifyShared.framework, checked on Spotify 9.2.2) reads the ID from one Keychain item:
// generic password, service "Spotify.base", account "deviceId", no access group. When the item is missing it makes
// a new ID from random bytes and adds it. Downloads are registered with Spotify per device, so a new ID makes Spotify
// check every downloaded song with its servers again before it counts it as downloaded, which needs a connection
// and takes a long time for a large library. The Keychain does not travel with the data folder: under LiveContainer
// each host app (LiveContainer, LiveContainer2, ...) has its own, and reinstalling or re-signing the host empties it.
//
// Here the ID is also kept as a file in the data folder (Application Support/Pixie/DeviceID), which a reinstall
// keeps. At load, before Spotify reads the Keychain, the file's ID is put back into the Keychain. The file wins over
// a different ID in the Keychain: the downloads in this data folder belong to the file's ID. When neither has one
// yet, the ID Spotify makes is saved once the app is active. Log lines start with "[Pixie] device id:".
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <UIKit/UIKit.h>
#import "ProcessScope.h"

static NSDictionary *itemQuery(void) {
    return @{(__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
             (__bridge id)kSecAttrService: @"Spotify.base",
             (__bridge id)kSecAttrAccount: @"deviceId"};
}

static NSURL *fileURL(void) {
    NSURL *support = [NSFileManager.defaultManager URLsForDirectory:NSApplicationSupportDirectory inDomains:NSUserDomainMask].firstObject;
    return [[support URLByAppendingPathComponent:@"Pixie" isDirectory:YES] URLByAppendingPathComponent:@"DeviceID"];
}

// Spotify's IDs are 40 hex characters; anything that is not a short run of letters and digits is not one.
static BOOL plausible(NSData *data) {
    if (data.length < 16 || data.length > 128) return NO;
    const uint8_t *bytes = data.bytes;
    for (NSUInteger i = 0; i < data.length; i++) {
        uint8_t c = bytes[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))) return NO;
    }
    return YES;
}

// Only the first characters go in the log: enough to tell IDs apart, not the ID.
static NSString *shortID(NSData *data) {
    if (!data) return @"none";
    NSString *text = [[NSString alloc] initWithData:data encoding:NSASCIIStringEncoding] ?: @"?";
    return [[text substringToIndex:MIN((NSUInteger)6, text.length)] stringByAppendingString:@"…"];
}

static NSData *keychainID(OSStatus *statusOut) {
    NSMutableDictionary *query = [itemQuery() mutableCopy];
    query[(__bridge id)kSecReturnData] = @YES;
    query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
    CFTypeRef result = NULL;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
    if (statusOut) *statusOut = status;
    id value = result ? CFBridgingRelease(result) : nil;
    if (status != errSecSuccess || ![value isKindOfClass:NSData.class]) return nil;
    return plausible(value) ? value : nil;
}

static NSData *savedID(void) {
    NSData *data = [NSData dataWithContentsOfURL:fileURL()];
    return plausible(data) ? data : nil;
}

static void saveID(NSData *data) {
    NSURL *url = fileURL();
    [NSFileManager.defaultManager createDirectoryAtURL:url.URLByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:nil];
    NSError *error = nil;
    // Readable after the first unlock, like a Keychain item Spotify can read when it launches in the background.
    if (![data writeToURL:url options:NSDataWritingAtomic | NSDataWritingFileProtectionCompleteUntilFirstUserAuthentication error:&error])
        NSLog(@"[Pixie] device id: could not save %@: %@", shortID(data), error.localizedDescription);
    else NSLog(@"[Pixie] device id: saved %@ with the data", shortID(data));
}

static void restoreID(NSData *saved, NSData *current) {
    OSStatus status;
    if (current) {
        status = SecItemUpdate((__bridge CFDictionaryRef)itemQuery(), (__bridge CFDictionaryRef)@{(__bridge id)kSecValueData: saved});
    } else {
        NSMutableDictionary *item = [itemQuery() mutableCopy];
        item[(__bridge id)kSecValueData] = saved;
        item[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
        status = SecItemAdd((__bridge CFDictionaryRef)item, NULL);
    }
    if (status == errSecSuccess) NSLog(@"[Pixie] device id: restored %@ (Keychain had %@)", shortID(saved), shortID(current));
    else NSLog(@"[Pixie] device id: could not restore %@, Keychain error %d; Spotify keeps its own", shortID(saved), (int)status);
}

// After launch: save the ID Spotify made, or note that Spotify read the Keychain before the restore.
static void checkAfterLaunch(void) {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        OSStatus status = errSecSuccess;
        NSData *current = keychainID(&status), *saved = savedID();
        if (!current) NSLog(@"[Pixie] device id: Keychain has none after launch (status %d)", (int)status);
        else if (!saved) saveID(current);
        else if (![saved isEqualToData:current])
            NSLog(@"[Pixie] device id: Spotify uses %@, not the saved %@; it is restored at the next launch", shortID(current), shortID(saved));
    });
}

__attribute__((constructor)) static void SAPKeepDeviceID(void) {
    @autoreleasepool {
        NSBundle *host = NSBundle.mainBundle;
        if (SAPIsAppExtensionProcess(host.infoDictionary, host.bundlePath)) return;
        NSData *current = keychainID(NULL), *saved = savedID();
        if (saved && ![saved isEqualToData:current]) restoreID(saved, current);
        else if (!saved && current) saveID(current);
        // Neither, or a restore Spotify may have raced: look again once the app is up.
        if (!saved || ![saved isEqualToData:current]) {
            __block id observer = [NSNotificationCenter.defaultCenter addObserverForName:UIApplicationDidBecomeActiveNotification
                                                                                  object:nil queue:nil usingBlock:^(NSNotification *note) {
                [NSNotificationCenter.defaultCenter removeObserver:observer];
                observer = nil;
                checkAfterLaunch();
            }];
        }
    }
}
