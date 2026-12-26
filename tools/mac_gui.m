#import <Cocoa/Cocoa.h>

@protocol DropZoneDelegate <NSObject>
- (void)dropZoneDidReceiveFile:(NSString *)path;
@end

@interface DropZoneView : NSView
@property (weak) id<DropZoneDelegate> delegate;
@property (assign) BOOL highlighted;
@property (assign) BOOL hasFile;
@property (strong) NSTextField *titleLabel;
@property (strong) NSTextField *pathLabel;
@property (strong) NSTextField *statusLabel;
@end

typedef struct {
    char ch;
    int width;
    uint8_t rows[9];
} DotGlyph;

static const DotGlyph kDotGlyphs[] = {
    {'D', 5, {0x1E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x1E, 0x00, 0x00}},
    {'r', 4, {0x00, 0x00, 0x0B, 0x0C, 0x08, 0x08, 0x08, 0x00, 0x00}},
    {'o', 5, {0x00, 0x00, 0x0E, 0x11, 0x11, 0x11, 0x0E, 0x00, 0x00}},
    {'p', 5, {0x00, 0x00, 0x1E, 0x11, 0x11, 0x11, 0x1E, 0x10, 0x10}},
    {'f', 4, {0x03, 0x04, 0x0E, 0x04, 0x04, 0x04, 0x04, 0x00, 0x00}},
    {'i', 1, {0x01, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00}},
    {'l', 1, {0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00}},
    {'e', 5, {0x00, 0x00, 0x0E, 0x11, 0x1F, 0x10, 0x0E, 0x00, 0x00}},
    {'d', 5, {0x01, 0x01, 0x0F, 0x11, 0x11, 0x11, 0x0F, 0x00, 0x00}},
    {' ', 3, {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
};

static const DotGlyph *findDotGlyph(char c) {
    for (size_t i = 0; i < sizeof(kDotGlyphs) / sizeof(kDotGlyphs[0]); i++) {
        if (kDotGlyphs[i].ch == c) return &kDotGlyphs[i];
    }
    return &kDotGlyphs[(sizeof(kDotGlyphs) / sizeof(kDotGlyphs[0])) - 1];
}

static void drawDotMatrixText(const char *text, NSRect bounds, NSColor *color) {
    int totalCols = 0;
    size_t len = strlen(text);
    for (size_t i = 0; i < len; i++) {
        totalCols += findDotGlyph(text[i])->width;
        if (i + 1 < len) totalCols += 2;
    }
    const CGFloat step = 3.2;
    const CGFloat dot = 2.4;
    const CGFloat totalW = (totalCols - 1) * step + dot;
    const CGFloat capH = 6 * step + dot; // visually center on the 7-row body
    const CGFloat startX = NSMidX(bounds) - totalW * 0.5;
    const CGFloat topY = NSMidY(bounds) + capH * 0.5 - dot;

    [color setFill];
    int colOffset = 0;
    for (size_t i = 0; i < len; i++) {
        const DotGlyph *g = findDotGlyph(text[i]);
        for (int r = 0; r < 9; r++) {
            uint8_t bits = g->rows[r];
            if (!bits) continue;
            for (int c = 0; c < g->width; c++) {
                if (bits & (1u << (g->width - 1 - c))) {
                    CGFloat x = startX + (colOffset + c) * step;
                    CGFloat y = topY - r * step;
                    [[NSBezierPath bezierPathWithOvalInRect:NSMakeRect(x, y, dot, dot)] fill];
                }
            }
        }
        colOffset += g->width + 2;
    }
}

@implementation DropZoneView
- (instancetype)initWithFrame:(NSRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        [self registerForDraggedTypes:@[NSPasteboardTypeFileURL]];
        self.titleLabel = [NSTextField labelWithString:@""];
        self.titleLabel.alignment = NSTextAlignmentCenter;
        self.titleLabel.font = [NSFont systemFontOfSize:15.0 weight:NSFontWeightSemibold];
        self.titleLabel.frame = NSMakeRect(16, frame.size.height - 42, frame.size.width - 32, 22);
        self.titleLabel.autoresizingMask = NSViewWidthSizable | NSViewMinYMargin;
        self.titleLabel.hidden = YES;
        [self addSubview:self.titleLabel];

        self.pathLabel = [NSTextField labelWithString:@""];
        self.pathLabel.alignment = NSTextAlignmentCenter;
        self.pathLabel.textColor = [NSColor secondaryLabelColor];
        self.pathLabel.font = [NSFont systemFontOfSize:12.0];
        self.pathLabel.lineBreakMode = NSLineBreakByTruncatingMiddle;
        self.pathLabel.frame = NSMakeRect(16, frame.size.height - 66, frame.size.width - 32, 18);
        self.pathLabel.autoresizingMask = NSViewWidthSizable | NSViewMinYMargin;
        self.pathLabel.hidden = YES;
        [self addSubview:self.pathLabel];

        self.statusLabel = [NSTextField labelWithString:@""];
        self.statusLabel.alignment = NSTextAlignmentCenter;
        self.statusLabel.font = [NSFont systemFontOfSize:12.0 weight:NSFontWeightMedium];
        self.statusLabel.lineBreakMode = NSLineBreakByTruncatingTail;
        self.statusLabel.frame = NSMakeRect(16, 12, frame.size.width - 32, 20);
        self.statusLabel.autoresizingMask = NSViewWidthSizable | NSViewMaxYMargin;
        self.statusLabel.hidden = YES;
        [self addSubview:self.statusLabel];
    }
    return self;
}

- (void)drawRect:(NSRect)dirtyRect {
    [super drawRect:dirtyRect];
    NSRect r = NSInsetRect(self.bounds, 4, 4);
    NSBezierPath *p = [NSBezierPath bezierPathWithRoundedRect:r xRadius:12 yRadius:12];
    [(self.highlighted ? [[NSColor controlAccentColor] colorWithAlphaComponent:0.14]
                       : [[NSColor controlBackgroundColor] colorWithAlphaComponent:0.75]) setFill];
    [p fill];
    CGFloat dash[2] = {6.0, 4.0};
    [p setLineDash:dash count:2 phase:0.0];
    [p setLineWidth:self.highlighted ? 2.5 : 1.5];
    [(self.highlighted ? [NSColor controlAccentColor] : [NSColor separatorColor]) setStroke];
    [p stroke];

    if (!self.hasFile) {
        NSColor *c = self.highlighted ? [NSColor controlAccentColor] : [NSColor labelColor];
        drawDotMatrixText("Drop file or folder", r, c);
    }
}

- (NSDragOperation)draggingEntered:(id<NSDraggingInfo>)sender {
    self.highlighted = YES;
    [self setNeedsDisplay:YES];
    return NSDragOperationCopy;
}

- (void)draggingExited:(id<NSDraggingInfo>)sender {
    self.highlighted = NO;
    [self setNeedsDisplay:YES];
}

- (BOOL)performDragOperation:(id<NSDraggingInfo>)sender {
    self.highlighted = NO;
    [self setNeedsDisplay:YES];
    NSURL *url = [NSURL URLFromPasteboard:[sender draggingPasteboard]];
    if (url && url.isFileURL && self.delegate) {
        [self.delegate dropZoneDidReceiveFile:url.path];
        return YES;
    }
    return NO;
}
@end

@interface AppController : NSObject <NSApplicationDelegate, DropZoneDelegate>
@property (strong) NSWindow *window;
@property (strong) DropZoneView *dropZone;
@property (strong) NSTextView *logView;
@property (strong) NSButton *chooseBtn;
@property (strong) NSButton *auditBtn;
@property (strong) NSButton *buildBtn;
@property (strong) NSButton *revealBtn;
@property (strong) NSProgressIndicator *spinner;
@property (strong) NSString *selectedPath;
@property (strong) NSString *lastOutputPath;
@property (strong) NSString *repoRoot;
@property (strong) NSString *bundleFrameworks;
@property (strong) NSString *bundleBin;
@property (strong) NSTask *activeTask;
@end

@implementation AppController
- (NSString *)resolveRepoRoot {
    const char *env = getenv("X64_RECOMP_ROOT");
    if (env && env[0]) return [NSString stringWithUTF8String:env];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *resPath = [[NSBundle mainBundle] resourcePath];
    if (resPath) {
        NSString *bundled = [resPath stringByAppendingPathComponent:@"recomp"];
        if ([fm fileExistsAtPath:[bundled stringByAppendingPathComponent:@"tools/recomp_exe.py"]]) {
            return bundled;
        }
    }
    NSString *bundleDir = [[[NSBundle mainBundle] bundlePath] stringByDeletingLastPathComponent];
    NSString *cand1 = [bundleDir stringByDeletingLastPathComponent];
    if ([fm fileExistsAtPath:[cand1 stringByAppendingPathComponent:@"tools/recomp_exe.py"]]) {
        return cand1;
    }
    if ([fm fileExistsAtPath:[bundleDir stringByAppendingPathComponent:@"tools/recomp_exe.py"]]) {
        return bundleDir;
    }
    return [fm currentDirectoryPath];
}

- (NSDictionary<NSString *, NSString *> *)buildChildEnv {
    NSMutableDictionary *env = [NSMutableDictionary dictionaryWithDictionary:[[NSProcessInfo processInfo] environment]];
    NSMutableArray<NSString *> *paths = [NSMutableArray array];
    if (self.bundleBin && [[NSFileManager defaultManager] fileExistsAtPath:self.bundleBin]) {
        [paths addObject:self.bundleBin];
    }
    [paths addObjectsFromArray:@[@"/usr/bin", @"/bin", @"/usr/sbin", @"/sbin", @"/opt/homebrew/bin", @"/usr/local/bin"]];
    env[@"PATH"] = [paths componentsJoinedByString:@":"];
    env[@"PYTHONUNBUFFERED"] = @"1";
    if (self.bundleFrameworks && [[NSFileManager defaultManager] fileExistsAtPath:self.bundleFrameworks]) {
        NSString *x86dec = [self.bundleFrameworks stringByAppendingPathComponent:@"libx86dec.dylib"];
        if ([[NSFileManager defaultManager] fileExistsAtPath:x86dec]) {
            env[@"X86DEC_LIB"] = x86dec;
        }
        env[@"DYLD_FALLBACK_LIBRARY_PATH"] = self.bundleFrameworks;
    }
    return env;
}

- (void)appendLog:(NSString *)text {
    dispatch_async(dispatch_get_main_queue(), ^{
        NSAttributedString *as = [[NSAttributedString alloc]
            initWithString:text
                attributes:@{
                    NSFontAttributeName: [NSFont monospacedSystemFontOfSize:11.5 weight:NSFontWeightRegular],
                    NSForegroundColorAttributeName: [NSColor labelColor],
                }];
        [self.logView.textStorage appendAttributedString:as];
        [self.logView scrollRangeToVisible:NSMakeRange(self.logView.string.length, 0)];
    });
}

- (void)setBusy:(BOOL)busy {
    dispatch_async(dispatch_get_main_queue(), ^{
        self.chooseBtn.enabled = !busy;
        self.auditBtn.enabled  = !busy && self.selectedPath != nil;
        self.buildBtn.enabled  = !busy && self.selectedPath != nil;
        self.revealBtn.enabled = !busy && self.lastOutputPath != nil &&
                                 [[NSFileManager defaultManager] fileExistsAtPath:self.lastOutputPath];
        if (busy) [self.spinner startAnimation:nil];
        else      [self.spinner stopAnimation:nil];
    });
}

- (void)runPreflightForPath:(NSString *)path {
    NSString *auditScript = [self.repoRoot stringByAppendingPathComponent:@"tools/audit_pe64.py"];
    if (![[NSFileManager defaultManager] fileExistsAtPath:auditScript]) return;
    NSString *low = path.lowercaseString;
    if ([low hasSuffix:@".zip"] || [low hasSuffix:@".dmg"]) {
        self.dropZone.statusLabel.stringValue = @"Archive";
        self.dropZone.statusLabel.textColor = [NSColor systemBlueColor];
        return;
    }
    if ([low hasSuffix:@".vst"]) {
        self.dropZone.statusLabel.stringValue = @"Ready: VST2";
        self.dropZone.statusLabel.textColor = [NSColor systemGreenColor];
        return;
    }
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSTask *t = [[NSTask alloc] init];
        t.executableURL = [NSURL fileURLWithPath:@"/usr/bin/python3"];
        t.arguments = @[auditScript, @"--preflight", @"--json", path];
        t.environment = [self buildChildEnv];
        NSPipe *outP = [NSPipe pipe];
        t.standardOutput = outP;
        t.standardError = [NSPipe pipe];
        if (![t launchAndReturnError:nil]) return;
        NSData *data = [[outP fileHandleForReading] readDataToEndOfFile];
        [t waitUntilExit];
        NSDictionary *rep = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if (![rep isKindOfClass:[NSDictionary class]]) return;
        NSString *status = rep[@"status"] ?: @"ready";
        NSString *fmt = rep[@"format"] ?: @"unknown";
        NSArray *engines = rep[@"engines"] ?: @[];
        NSArray *blockers = rep[@"blockers"] ?: @[];
        NSArray *warnings = rep[@"warnings"] ?: @[];
        dispatch_async(dispatch_get_main_queue(), ^{
            if (![self.selectedPath isEqualToString:path]) return;
            if ([status isEqualToString:@"blocked"] && blockers.count > 0) {
                NSDictionary *b = blockers[0];
                self.dropZone.statusLabel.stringValue = [NSString stringWithFormat:@"Blocked: %@", b[@"title"] ?: @"Unsupported"];
                self.dropZone.statusLabel.textColor = [NSColor systemRedColor];
                [self appendLog:[NSString stringWithFormat:@"Pre-flight BLOCKED: %@ (%@)\n", b[@"title"], b[@"detail"]]];
            } else if ([status isEqualToString:@"warning"] && warnings.count > 0) {
                NSDictionary *w = warnings[0];
                self.dropZone.statusLabel.stringValue = [NSString stringWithFormat:@"Warning (%@): %@", fmt.uppercaseString, w[@"title"]];
                self.dropZone.statusLabel.textColor = [NSColor systemOrangeColor];
            } else {
                NSString *eng = engines.count > 0 ? [NSString stringWithFormat:@" (%@)", [engines componentsJoinedByString:@", "]] : @"";
                self.dropZone.statusLabel.stringValue = [NSString stringWithFormat:@"Ready: %@%@", fmt.uppercaseString, eng];
                self.dropZone.statusLabel.textColor = [NSColor systemGreenColor];
            }
        });
    });
}

- (void)dropZoneDidReceiveFile:(NSString *)path {
    self.selectedPath = path;
    self.dropZone.hasFile = YES;
    self.dropZone.titleLabel.hidden = NO;
    self.dropZone.pathLabel.hidden = NO;
    self.dropZone.statusLabel.hidden = NO;
    self.dropZone.titleLabel.stringValue = [path lastPathComponent];
    self.dropZone.pathLabel.stringValue = [path stringByDeletingLastPathComponent];
    self.dropZone.statusLabel.stringValue = @"Checking...";
    [self.dropZone setNeedsDisplay:YES];
    self.dropZone.statusLabel.textColor = [NSColor secondaryLabelColor];
    self.auditBtn.enabled = YES;
    self.buildBtn.enabled = YES;
    BOOL isVst = [path.lowercaseString hasSuffix:@".vst"];
    self.buildBtn.title = isVst ? @"Build Audio Unit" : @"Build .dmg";
    [self appendLog:[NSString stringWithFormat:@"Selected: %@\n", path]];
    [self runPreflightForPath:path];
}

- (void)onChoose:(id)sender {
    (void)sender;
    NSOpenPanel *panel = [NSOpenPanel openPanel];
    panel.canChooseFiles = YES;
    panel.canChooseDirectories = YES;
    panel.allowsMultipleSelection = NO;
    if ([panel runModal] == NSModalResponseOK && panel.URL) {
        [self dropZoneDidReceiveFile:panel.URL.path];
    }
}

- (void)onReveal:(id)sender {
    (void)sender;
    if (self.lastOutputPath && [[NSFileManager defaultManager] fileExistsAtPath:self.lastOutputPath]) {
        [[NSWorkspace sharedWorkspace] activateFileViewerSelectingURLs:@[[NSURL fileURLWithPath:self.lastOutputPath]]];
    }
}

- (void)runRecompArgs:(NSArray<NSString *> *)args expectedOutput:(NSString *)expectedOut {
    if (!self.selectedPath || self.activeTask) return;
    NSString *script = [self.repoRoot stringByAppendingPathComponent:@"tools/recomp_exe.py"];
    if (![[NSFileManager defaultManager] fileExistsAtPath:script]) {
        [self appendLog:[NSString stringWithFormat:@"Error: tools/recomp_exe.py not found under %@\n", self.repoRoot]];
        return;
    }
    [self setBusy:YES];
    self.logView.string = @"";
    [self appendLog:[NSString stringWithFormat:@"Running static recompiler on %@\n\n", self.selectedPath]];

    NSTask *task = [[NSTask alloc] init];
    task.executableURL = [NSURL fileURLWithPath:@"/usr/bin/python3"];
    task.arguments = [@[script] arrayByAddingObjectsFromArray:args];
    task.currentDirectoryURL = [NSURL fileURLWithPath:NSHomeDirectory()];
    task.environment = [self buildChildEnv];

    NSPipe *pipe = [NSPipe pipe];
    task.standardOutput = pipe;
    task.standardError  = pipe;
    pipe.fileHandleForReading.readabilityHandler = ^(NSFileHandle *fh) {
        NSData *data = [fh availableData];
        if (data.length > 0) {
            NSString *s = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
            if (!s) s = [[NSString alloc] initWithData:data encoding:NSISOLatin1StringEncoding];
            if (s) [self appendLog:s];
        } else {
            fh.readabilityHandler = nil;
        }
    };
    __weak AppController *weakSelf = self;
    task.terminationHandler = ^(NSTask *t) {
        pipe.fileHandleForReading.readabilityHandler = nil;
        if (t.terminationStatus == 0 && expectedOut) {
            weakSelf.lastOutputPath = expectedOut;
            [weakSelf appendLog:[NSString stringWithFormat:@"\nDone! Output ready: %@\n", expectedOut]];
        } else {
            [weakSelf appendLog:[NSString stringWithFormat:@"\nFinished with exit code %d\n", t.terminationStatus]];
        }
        weakSelf.activeTask = nil;
        [weakSelf setBusy:NO];
    };
    NSError *err = nil;
    if ([task launchAndReturnError:&err]) {
        self.activeTask = task;
    } else {
        [self appendLog:[NSString stringWithFormat:@"Launch error: %@\n", err.localizedDescription]];
        [self setBusy:NO];
    }
}

- (void)onAudit:(id)sender {
    (void)sender;
    if (!self.selectedPath) return;
    [self runRecompArgs:@[self.selectedPath, @"--audit"] expectedOutput:nil];
}

- (void)onBuildDmg:(id)sender {
    (void)sender;
    if (!self.selectedPath) return;
    NSString *stem = [[self.selectedPath lastPathComponent] stringByDeletingPathExtension];
    if (stem.length == 0) stem = [self.selectedPath lastPathComponent];
    BOOL isVst = [self.selectedPath.lowercaseString hasSuffix:@".vst"];
    if (!isVst && [self.selectedPath.lowercaseString hasSuffix:@".dll"]) {
        NSData *raw = [NSData dataWithContentsOfFile:self.selectedPath options:NSDataReadingMappedIfSafe error:nil];
        if (raw && [raw rangeOfData:[@"VSTPluginMain" dataUsingEncoding:NSASCIIStringEncoding] options:0 range:NSMakeRange(0, raw.length)].location != NSNotFound)
            isVst = YES;
    }
    NSString *downloads = [NSHomeDirectory() stringByAppendingPathComponent:@"Downloads"];
    NSString *outPath = [downloads stringByAppendingPathComponent:
                         [stem stringByAppendingString:(isVst ? @".component" : @".dmg")]];
    if (isVst) {
        [self runRecompArgs:@[self.selectedPath, @"--app", outPath] expectedOutput:outPath];
    } else {
        [self runRecompArgs:@[self.selectedPath, @"--dmg", outPath] expectedOutput:outPath];
    }
}

- (BOOL)application:(NSApplication *)sender openFile:(NSString *)filename {
    (void)sender;
    if (filename.length > 0) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self dropZoneDidReceiveFile:filename];
        });
        return YES;
    }
    return NO;
}

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    (void)notification;
    self.repoRoot = [self resolveRepoRoot];
    NSString *bundlePath = [[NSBundle mainBundle] bundlePath];
    self.bundleFrameworks = [bundlePath stringByAppendingPathComponent:@"Contents/Frameworks"];
    self.bundleBin = [bundlePath stringByAppendingPathComponent:@"Contents/Resources/bin"];

    NSRect frame = NSMakeRect(0, 0, 720, 520);
    self.window = [[NSWindow alloc] initWithContentRect:frame
                                              styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable |
                                                         NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable)
                                                backing:NSBackingStoreBuffered
                                                  defer:NO];
    self.window.title = @"x64-mac-recomp";
    [self.window center];

    NSView *cv = self.window.contentView;
    self.dropZone = [[DropZoneView alloc] initWithFrame:NSMakeRect(16, 388, 688, 116)];
    self.dropZone.delegate = self;
    self.dropZone.autoresizingMask = NSViewWidthSizable | NSViewMinYMargin;
    [cv addSubview:self.dropZone];

    self.chooseBtn = [NSButton buttonWithTitle:@"Choose..." target:self action:@selector(onChoose:)];
    self.chooseBtn.frame = NSMakeRect(16, 344, 100, 32);
    self.chooseBtn.autoresizingMask = NSViewMaxXMargin | NSViewMinYMargin;
    [cv addSubview:self.chooseBtn];

    self.auditBtn = [NSButton buttonWithTitle:@"Audit" target:self action:@selector(onAudit:)];
    self.auditBtn.frame = NSMakeRect(124, 344, 78, 32);
    self.auditBtn.enabled = NO;
    self.auditBtn.autoresizingMask = NSViewMaxXMargin | NSViewMinYMargin;
    [cv addSubview:self.auditBtn];

    self.buildBtn = [NSButton buttonWithTitle:@"Build .dmg" target:self action:@selector(onBuildDmg:)];
    self.buildBtn.bezelStyle = NSBezelStyleRounded;
    self.buildBtn.keyEquivalent = @"\r";
    self.buildBtn.frame = NSMakeRect(210, 344, 116, 32);
    self.buildBtn.enabled = NO;
    self.buildBtn.autoresizingMask = NSViewMaxXMargin | NSViewMinYMargin;
    [cv addSubview:self.buildBtn];

    self.revealBtn = [NSButton buttonWithTitle:@"Reveal" target:self action:@selector(onReveal:)];
    self.revealBtn.frame = NSMakeRect(334, 344, 88, 32);
    self.revealBtn.enabled = NO;
    self.revealBtn.autoresizingMask = NSViewMaxXMargin | NSViewMinYMargin;
    [cv addSubview:self.revealBtn];

    self.spinner = [[NSProgressIndicator alloc] initWithFrame:NSMakeRect(434, 351, 18, 18)];
    self.spinner.style = NSProgressIndicatorStyleSpinning;
    self.spinner.displayedWhenStopped = NO;
    self.spinner.autoresizingMask = NSViewMaxXMargin | NSViewMinYMargin;
    [cv addSubview:self.spinner];

    NSScrollView *scroll = [[NSScrollView alloc] initWithFrame:NSMakeRect(16, 16, 688, 316)];
    scroll.hasVerticalScroller = YES;
    scroll.borderType = NSBezelBorder;
    scroll.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    self.logView = [[NSTextView alloc] initWithFrame:scroll.bounds];
    self.logView.editable = NO;
    self.logView.autoresizingMask = NSViewWidthSizable;
    scroll.documentView = self.logView;
    [cv addSubview:scroll];

    [self.window makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
}

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)sender {
    (void)sender;
    return YES;
}
@end

int main(int argc, const char *argv[]) {
    (void)argc; (void)argv;
    @autoreleasepool {
        NSApplication *app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyRegular];
        AppController *ctrl = [[AppController alloc] init];
        app.delegate = ctrl;
        [app run];
    }
    return 0;
}
