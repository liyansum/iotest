#import "ViewController.h"
#import "scaler_trigger.h"

@interface ViewController ()
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) UILabel *lastCaseLabel;
@property (nonatomic, strong) UIButton *safeButton;
@property (nonatomic, strong) UIButton *targetedButton;
@property (nonatomic, strong) UIButton *tileButton;
@property (nonatomic, strong) UIButton *cropButton;
@property (nonatomic, strong) UIButton *directButton;
@property (nonatomic, strong) UIButton *crossButton;
@property (nonatomic, strong) UIButton *fullButton;
@end

@implementation ViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor systemBackgroundColor];
    self.title = @"Scaler Probe";

    UILabel *title = [[UILabel alloc] init];
    title.text = @"iOS 27.0.1 AppleM2ScalerCSCDriver probe";
    title.font = [UIFont boldSystemFontOfSize:18];
    title.numberOfLines = 0;
    title.textAlignment = NSTextAlignmentCenter;

    UILabel *note = [[UILabel alloc] init];
    note.text = @"Safe test first. Direct IOKit checks the 420f stride OOB inside plane2. Direct cross removes the absorb plane and checks 8 victim surfaces allocated after the destination. Full matrix may panic.\nAfter a reboot, check Files > ScalerProbe > last_case.txt or cases.log.";
    note.font = [UIFont systemFontOfSize:13];
    note.textColor = [UIColor secondaryLabelColor];
    note.numberOfLines = 0;
    note.textAlignment = NSTextAlignmentCenter;

    self.statusLabel = [[UILabel alloc] init];
    self.statusLabel.text = @"idle";
    self.statusLabel.font = [UIFont monospacedSystemFontOfSize:13 weight:UIFontWeightRegular];
    self.statusLabel.numberOfLines = 0;
    self.statusLabel.textAlignment = NSTextAlignmentCenter;

    self.lastCaseLabel = [[UILabel alloc] init];
    self.lastCaseLabel.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightRegular];
    self.lastCaseLabel.numberOfLines = 0;
    self.lastCaseLabel.textAlignment = NSTextAlignmentLeft;

    self.safeButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.safeButton setTitle:@"Run safe test" forState:UIControlStateNormal];
    [self.safeButton addTarget:self action:@selector(runSafe) forControlEvents:UIControlEventTouchUpInside];

    self.targetedButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.targetedButton setTitle:@"Run field sweep (big dest)" forState:UIControlStateNormal];
    [self.targetedButton addTarget:self action:@selector(runTargeted) forControlEvents:UIControlEventTouchUpInside];

    self.tileButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.tileButton setTitle:@"Run tile targeted" forState:UIControlStateNormal];
    [self.tileButton addTarget:self action:@selector(runTileTargeted) forControlEvents:UIControlEventTouchUpInside];

    self.cropButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.cropButton setTitle:@"Run crop 0x100000" forState:UIControlStateNormal];
    [self.cropButton addTarget:self action:@selector(runCrop100000) forControlEvents:UIControlEventTouchUpInside];

    self.directButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.directButton setTitle:@"Run direct IOKit" forState:UIControlStateNormal];
    [self.directButton addTarget:self action:@selector(runDirect) forControlEvents:UIControlEventTouchUpInside];

    self.crossButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.crossButton setTitle:@"Run direct cross-surface" forState:UIControlStateNormal];
    [self.crossButton addTarget:self action:@selector(runCross) forControlEvents:UIControlEventTouchUpInside];

    self.fullButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.fullButton setTitle:@"Run full matrix (may panic)" forState:UIControlStateNormal];
    [self.fullButton addTarget:self action:@selector(confirmFull) forControlEvents:UIControlEventTouchUpInside];

    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:
                          @[ title, note, self.statusLabel, self.safeButton, self.targetedButton, self.tileButton, self.cropButton, self.directButton, self.crossButton, self.fullButton, self.lastCaseLabel ]];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 16;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:stack];

    UILayoutGuide *guide = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [stack.leadingAnchor constraintEqualToAnchor:guide.leadingAnchor constant:20],
        [stack.trailingAnchor constraintEqualToAnchor:guide.trailingAnchor constant:-20],
        [stack.topAnchor constraintEqualToAnchor:guide.topAnchor constant:24],
    ]];

    [self refreshLastCase];
}

- (void)refreshLastCase {
    NSArray *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *path = [docs.firstObject stringByAppendingPathComponent:@"last_case.txt"];
    NSString *s = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:NULL];
    self.lastCaseLabel.text = s.length ? [@"last case:\n" stringByAppendingString:s] : @"last case: (none)";
}

- (void)runSafe {
    [self runProbe:0];
}

- (void)runTargeted {
    [self runProbe:1];
}

- (void)runTileTargeted {
    [self runProbe:3];
}

- (void)runCrop100000 {
    [self runProbe:4];
}

- (void)runDirect {
    [self runProbe:5];
}

- (void)runCross {
    [self runProbe:6];
}

- (void)confirmFull {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Full matrix"
                                                                   message:@"This will exercise malformed crop layouts and may panic the device. Continue?"
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"Run" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *a) {
        [self runProbe:2];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)runProbe:(int)mode {
    self.safeButton.enabled = NO;
    self.targetedButton.enabled = NO;
    self.tileButton.enabled = NO;
    self.cropButton.enabled = NO;
    self.directButton.enabled = NO;
    self.crossButton.enabled = NO;
    self.fullButton.enabled = NO;
    NSString *name = mode == 0 ? @"safe test" : (mode == 1 ? @"field sweep" : (mode == 3 ? @"tile targeted" : (mode == 4 ? @"crop 0x100000" : (mode == 5 ? @"direct IOKit" : (mode == 6 ? @"direct cross" : @"full matrix")))));
    self.statusLabel.text = [NSString stringWithFormat:@"running %@...", name];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        int r = run_scaler_probe(mode);
        dispatch_async(dispatch_get_main_queue(), ^{
            self.statusLabel.text = [NSString stringWithFormat:@"run_scaler_probe(%d) = %d", mode, r];
            self.safeButton.enabled = YES;
            self.targetedButton.enabled = YES;
            self.tileButton.enabled = YES;
            self.cropButton.enabled = YES;
            self.directButton.enabled = YES;
            self.crossButton.enabled = YES;
            self.fullButton.enabled = YES;
            [self refreshLastCase];
        });
    });
}

@end
