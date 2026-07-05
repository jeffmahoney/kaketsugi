// Package plugin defines the plugin interface for package-type-specific
// behavior in the Kaketsugi pipeline.
//
// Plugins register for a package type (e.g., "kernel", "rpm-spec") and
// implement one or more stage-specific interfaces. The pipeline dispatches
// to the appropriate plugin based on the package type determined during
// Stage 4 (Affected Product Identification).
//
// Two built-in plugins are provided:
//   - RPMSpecPlugin: handles the common case of RPM packages with patches
//     managed directly in the spec file. This is the default.
//   - KernelPlugin: handles the kernel-source package, which uses a
//     tarball-plus-patch-series layout with series.conf for patch ordering.
//
// Additional plugins can be registered without modifying core pipeline code.
package plugin

import "context"

// Registry manages plugin registration and lookup.
type Registry struct {
	plugins map[string]Plugin
}

// NewRegistry creates a new plugin registry with the built-in plugins
// pre-registered.
func NewRegistry() *Registry {
	return &Registry{
		plugins: make(map[string]Plugin),
	}
}

// Register adds a plugin for the given package type. If a plugin is already
// registered for that type, it is replaced.
func (r *Registry) Register(packageType string, p Plugin) {
	r.plugins[packageType] = p
}

// Get returns the plugin for the given package type, falling back to the
// default "rpm-spec" plugin if no specific plugin is registered.
func (r *Registry) Get(packageType string) Plugin {
	if p, ok := r.plugins[packageType]; ok {
		return p
	}
	return r.plugins["rpm-spec"]
}

// Plugin is the base interface that all plugins must implement.
// Stage-specific behavior is defined by optional interfaces below.
// A plugin may implement any subset of them; the pipeline checks via
// type assertion before dispatching.
type Plugin interface {
	// PackageType returns the package type this plugin handles
	// (e.g., "kernel", "rpm-spec").
	PackageType() string
}

// --- Stage-specific interfaces ---

// SourceRetriever retrieves package source for a given product release.
// Corresponds to Stage 4.
type SourceRetriever interface {
	// GetSource retrieves the package source for the given product.
	// Returns a SourceRef that can be used to create a workspace.
	GetSource(ctx context.Context, product, pkg string) (*SourceRef, error)
}

// SourceRef identifies a retrieved package source.
type SourceRef struct {
	Product    string `json:"product"`
	Package    string `json:"package"`
	SourceType string `json:"source_type"` // "ibs", "git", etc.
	SourceURL  string `json:"source_url"`
	Revision   string `json:"revision"`
	CacheKey   string `json:"cache_key"`
	LocalPath  string `json:"local_path"` // Path in the content-addressable cache.
}

// FixChecker determines whether a fix is already present in a given source.
// Corresponds to Stage 4.
type FixChecker interface {
	// IsFixed returns true if the patch is already applied to the source.
	IsFixed(ctx context.Context, source *SourceRef, patchContent []byte) (bool, error)
}

// PrerequisiteAnalyzer identifies prerequisite patches for a fix.
// Corresponds to Stage 5.
type PrerequisiteAnalyzer interface {
	// FindPrerequisites returns an ordered list of patches that must be
	// applied before the fix patch. The list may be empty.
	FindPrerequisites(ctx context.Context, source *SourceRef, patchContent []byte) ([]PatchInfo, error)
}

// PatchInfo describes a prerequisite patch.
type PatchInfo struct {
	CommitHash string `json:"commit_hash"`
	Subject    string `json:"subject"`
	Status     string `json:"status"` // "included", "missing", "not_required"
	Content    []byte `json:"content,omitempty"`
}

// PatchIntegrator adds a patch to the package's build configuration.
// Corresponds to Stage 6.
type PatchIntegrator interface {
	// IntegratePatch adds the patch file to the package's spec file,
	// series.conf, or equivalent. Returns the list of modified files.
	IntegratePatch(ctx context.Context, workspacePath string, patchFilename string) ([]string, error)
}

// Reviewer performs automated review of a patch application.
// Corresponds to Stage 9.
type Reviewer interface {
	// Review evaluates the patch application and returns a verdict.
	Review(ctx context.Context, input ReviewInput) (*ReviewOutput, error)
}

// ReviewInput provides context for the review.
type ReviewInput struct {
	WorkspacePath string         `json:"workspace_path"`
	PatchFile     string         `json:"patch_file"`
	ApplyMethod   string         `json:"apply_method"`
	Provenance    map[string]any `json:"provenance"`
}

// ReviewOutput is the result of an automated review.
type ReviewOutput struct {
	Verdict  string   `json:"verdict"` // "pass", "fail", "pass_with_comments"
	Reviewer string   `json:"reviewer"`
	Comments []string `json:"comments,omitempty"`
}

// Tester runs the test harness for a package.
// Corresponds to Stage 11.
type Tester interface {
	// Test executes the test harness and returns results.
	Test(ctx context.Context, input TestInput) (*TestOutput, error)
}

// TestInput provides context for testing.
type TestInput struct {
	BuildOutput map[string]any `json:"build_output"`
	Product     string         `json:"product"`
	Package     string         `json:"package"`
}

// TestOutput is the result of a test run.
type TestOutput struct {
	Success bool   `json:"success"`
	Harness string `json:"harness"`
	Passed  int    `json:"passed"`
	Failed  int    `json:"failed"`
	Skipped int    `json:"skipped"`
	LogURL  string `json:"log_url"`
}
