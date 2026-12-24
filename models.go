// Code generated from openapi.yaml in https://github.com/guardara/api (tools/types.mjs). DO NOT EDIT.

package guardara

import "time"

// Severity is how serious a problem is, from critical down to info.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// FindingStatus is where a finding stands.
type FindingStatus string

const (
	FindingStatusOpen       FindingStatus = "open"
	FindingStatusSuppressed FindingStatus = "suppressed"
	FindingStatusResolved   FindingStatus = "resolved"
)

// Token is the token you sent.
type Token struct {
	// The organization the token reads.
	OrganizationID int64 `json:"organization_id"`
	// The token's own id.
	TokenID int64 `json:"token_id"`
	// What the token can read.
	Scopes []string `json:"scopes"`
}

// Source is a Guardara Sensor source.
type Source struct {
	// The source's id.
	ID int64 `json:"id"`
	// The name your team gave it.
	Name string `json:"name"`
}

// RiskFactor is one reason behind a risk score. kind says which other fields are present.
type RiskFactor struct {
	// What the factor is about. One of severity, exposed, known-exploited, epss, attack-path,
	// sensitive-data, in-use, not-in-use.
	Kind string `json:"kind"`
	// Points it adds to the score. Negative when it lowers it.
	Points int `json:"points"`
	// With severity: the severity counted.
	Severity Severity `json:"severity,omitempty"`
	// With exposed: why the resource can be reached from the internet.
	Reason string `json:"reason,omitempty"`
	// With known-exploited and epss: the vulnerability.
	CVE string `json:"cve,omitempty"`
	// With known-exploited: whether CISA lists it as used by ransomware.
	Ransomware bool `json:"ransomware,omitempty"`
	// With epss: the probability of exploitation in the next 30 days.
	EPSS float64 `json:"epss,omitempty"`
	// With attack-path: the title of the path the resource starts.
	Path string `json:"path,omitempty"`
	// With attack-path: whether the path reaches sensitive data.
	Sensitive bool `json:"sensitive,omitempty"`
	// With sensitive-data: the data store the path reaches.
	Store string `json:"store,omitempty"`
	// With in-use: the file of the package that was used, and by which process.
	Evidence string `json:"evidence,omitempty"`
	// With not-in-use: how many days nothing used the package.
	Days int `json:"days,omitempty"`
}

// Reachability is whether a vulnerable package is used at runtime. Nil for other findings, and
// when no runtime sensor watched the host.
type Reachability struct {
	// What the sensor saw. One of in-use, not-in-use, unknown.
	State string `json:"state"`
	// When the package was last used.
	LastSeen *time.Time `json:"last_seen,omitempty"`
	// The file that was used, and by which process. Otherwise why the package counts as not in use,
	// or as unknown.
	Evidence string `json:"evidence,omitempty"`
	// How many days the sensor looks back.
	WindowDays int `json:"window_days"`
	// When the sensor began to watch.
	ObservedSince *time.Time `json:"observed_since,omitempty"`
}

// Workload is the container a runtime finding's process ran in. Nil for other findings.
type Workload struct {
	// The container's id.
	ContainerID string `json:"container_id"`
	// The container runtime. One of docker, containerd, cri-o.
	Runtime string `json:"runtime"`
	// The container's name.
	Name string `json:"name,omitempty"`
	// The image reference it started from.
	Image string `json:"image,omitempty"`
	// The image's registry digest.
	ImageDigest string `json:"image_digest,omitempty"`
	// The image's local id.
	ImageID string `json:"image_id,omitempty"`
	// The Kubernetes pod.
	Pod string `json:"pod,omitempty"`
	// The Kubernetes namespace.
	Namespace string `json:"namespace,omitempty"`
	// The container's name in the pod.
	Container string `json:"container,omitempty"`
	// The image's org.opencontainers.image.revision label.
	Revision string `json:"revision,omitempty"`
	// The image's org.opencontainers.image.source label.
	Source string `json:"source,omitempty"`
}

// Finding is one problem Guardara Sensor found on one resource.
type Finding struct {
	// The finding's id. Pages are in this order.
	ID int64 `json:"id"`
	// The Sensor source that reported it.
	Source Source `json:"source"`
	// Stays the same for the same problem on the same resource from one scan to the next.
	Fingerprint string `json:"fingerprint"`
	// The part of Guardara Sensor that found it, for example posture or runtime.
	FindingSource string `json:"finding_source"`
	// The check that found it, for example cwpp/vulnerable-package.
	CheckID string `json:"check_id"`
	// The area it belongs to: cspm cloud configuration, ciem identities and entitlements, iac
	// settings of workloads in a scanned Kubernetes cluster, k8s Kubernetes clusters and what the
	// admission webhook found, cwpp workloads and images, dspm sensitive data, runtime runtime
	// threats, graph combined risks, aispm AI services, waap web apps and APIs, serverless
	// serverless functions, surface external attack surface, dast web app testing, threat threat
	// detections, coverage scan coverage. New areas can be added.
	Domain string `json:"domain"`
	// The benchmark control the check maps to, such as CIS AWS 5.6. For a vulnerable package it is
	// the advisory's id, such as CVE-2024-5535, or DEBIAN-CVE-2024-5535 for a Debian package. Other
	// checks give a short label, such as attack-path. Can be empty.
	Control string `json:"control"`
	// Its severity, after any override your organization set.
	Severity Severity `json:"severity"`
	// Where it stands.
	Status FindingStatus `json:"status"`
	// The resource it is about. For a vulnerable package it is name@version, with the application's
	// path in front for a language package: source says which Sensor's machine it is on.
	Resource string `json:"resource"`
	// The cloud account. Empty when there is none.
	Account string `json:"account"`
	// The cloud region. Empty when there is none.
	Region string `json:"region"`
	// What is wrong.
	Title string `json:"title"`
	// Why it matters.
	Rationale string `json:"rationale"`
	// How to fix it.
	Remediation string `json:"remediation"`
	// How urgent it is to fix. Nil until it is scored.
	RiskScore *int `json:"risk_score"`
	// The reasons behind the score.
	RiskFactors []RiskFactor `json:"risk_factors"`
	// Whether a vulnerable package is used at runtime. Nil for other findings, and when no runtime
	// sensor watched the host.
	Reachability *Reachability `json:"reachability"`
	// The container a runtime finding's process ran in. Nil for other findings.
	Workload *Workload `json:"workload"`
	// The scanner's own severity when your organization overrides it. Nil otherwise.
	ReportedSeverity *Severity `json:"reported_severity"`
	// How many times it has been reported.
	ScanCount int `json:"scan_count"`
	// When it was first reported.
	FirstSeen time.Time `json:"first_seen"`
	// When it was last reported.
	LastSeen time.Time `json:"last_seen"`
	// When this record last changed. updated_since compares with this.
	UpdatedAt time.Time `json:"updated_at"`
}

// CloudCheck is the result of one check on one cloud resource.
type CloudCheck struct {
	// The result's id. Pages are in this order.
	ID int64 `json:"id"`
	// The connected cloud account it came from.
	IntegrationID int64 `json:"integration_id"`
	// The cloud. One of aws, azure, gcp, oci.
	Provider string `json:"provider"`
	// The check, for example cspm/imdsv2-not-enforced.
	CheckID string `json:"check_id"`
	// What the check says.
	CheckName string `json:"check_name"`
	// The group the check belongs to.
	Category string `json:"category"`
	// The result. One of pass, fail, warning, info.
	Status string `json:"status"`
	// Its severity, after any override your organization set.
	Severity *Severity `json:"severity"`
	// The kind of resource.
	ResourceType *string `json:"resource_type"`
	// The resource. For a vulnerable package it is the image, function or instance, followed by a
	// colon and the package.
	ResourceID *string `json:"resource_id"`
	// The cloud region.
	Region *string `json:"region"`
	// How to fix it.
	Remediation *string `json:"remediation"`
	// How urgent a failed result is to fix. Nil until it is scored.
	RiskScore *int `json:"risk_score"`
	// The reasons behind the score.
	RiskFactors []RiskFactor `json:"risk_factors"`
	// The scanner's own severity when your organization overrides it. Nil otherwise.
	ReportedSeverity *Severity `json:"reported_severity"`
	// When this result was first recorded. updated_at moves each time a scan reports it.
	CollectedAt time.Time `json:"collected_at"`
	// When this record last changed. updated_since compares with this.
	UpdatedAt time.Time `json:"updated_at"`
}

// Issue is the open findings on one asset, cloud resource or repository, with an owner and a due
// date.
type Issue struct {
	// The issue's id. Pages are in this order.
	ID int64 `json:"id"`
	// node for an asset Guardara Sensor reports, hosted for a resource in a connected account, code
	// for a repository. One of node, hosted, code.
	Kind string `json:"kind"`
	// What the issue is about.
	Title string `json:"title"`
	// The title of its worst finding.
	TopFinding string `json:"top_finding"`
	// The resource to fix.
	Resource string `json:"resource"`
	// The cloud account of an issue from Guardara Sensor. Nil for the others: source names the
	// connected account.
	Account *string `json:"account"`
	// Where its findings come from.
	Source IssueSource `json:"source"`
	// The repository, as owner/name. For a code issue, and for one from Guardara Sensor when the
	// container image names its source.
	Repository *string `json:"repository"`
	// The tags of an asset that Guardara Sensor reports. Nil for other issues.
	Tags map[string]string `json:"tags"`
	// Its worst finding's severity.
	Severity Severity `json:"severity"`
	// Its highest risk score.
	RiskScore *int `json:"risk_score"`
	// How many open findings it groups, or grouped when it was resolved.
	FindingCount int `json:"finding_count"`
	// The number of the person who owns it in Guardara AI. The API doesn't give a name: the issue's
	// page in Guardara AI shows it.
	OwnerUserID *int64 `json:"owner_user_id"`
	// Whether a person or an owner rule set the owner.
	OwnerSetBy *string `json:"owner_set_by"`
	// When it opened.
	OpenedAt time.Time `json:"opened_at"`
	// When it reached its current severity or a higher one. The time to fix counts from here.
	SeveritySince time.Time `json:"severity_since"`
	// When it is due. Nil when the severity has no deadline.
	DueAt *time.Time `json:"due_at"`
	// Whether it is open past its due date.
	Overdue bool `json:"overdue"`
	// When it was resolved.
	ResolvedAt *time.Time `json:"resolved_at"`
	// When this record last changed. updated_since compares with this.
	UpdatedAt time.Time `json:"updated_at"`
}

// IssueSource is where an issue's findings come from.
type IssueSource struct {
	// The Sensor source or connected account. Nil for code.
	ID *int64 `json:"id"`
	// Its name.
	Name string `json:"name"`
}

// SeverityCounts is a count for each severity that has any.
type SeverityCounts map[Severity]int

// Hop is one step of an attack path.
type Hop struct {
	// What the hop is. One of internet, workload, identity, cloud-identity, store, cluster, admin.
	Kind string `json:"kind"`
	// The resource at this hop.
	ID string `json:"id,omitempty"`
	// Its name.
	Label string `json:"label"`
	// How the hop before reaches it, for example a public IP or s3:GetObject.
	Via string `json:"via,omitempty"`
}

// LinkedFinding is a finding that is part of an attack path.
type LinkedFinding struct {
	// The finding or check result.
	ID int64 `json:"id"`
	// What is wrong.
	Title string `json:"title"`
	// Its severity.
	Severity Severity `json:"severity"`
	// The check that found it.
	CheckID string `json:"checkId"`
	// The resource it is about.
	Resource string `json:"resource"`
	// Its page in the console, as a path. Left out for a Sensor finding in a path that a check
	// reported.
	Href string `json:"href,omitempty"`
}

// PathLink is a group of findings that make up an attack path.
type PathLink struct {
	// What these findings are.
	Label string `json:"label"`
	// How many there are.
	Total int `json:"total"`
	// How many are open at each severity.
	Open SeverityCounts `json:"open"`
	// Up to five of them, worst first.
	Sample []LinkedFinding `json:"sample"`
}

// DataReached is the data store an attack path reaches. Nil for other kinds of path.
type DataReached struct {
	// The workload that can read the store. Empty when the store itself is public.
	Workload string `json:"workload"`
	// The store.
	Store string `json:"store"`
	// The store in words.
	Label string `json:"label"`
	// Whether the workload can read every store of this kind.
	All bool `json:"all"`
	// Whether sensitive data was found in it.
	Sensitive bool `json:"sensitive"`
}

// AssetExposure is how an asset can be reached.
type AssetExposure struct {
	// Whether it has a public IP.
	PublicIP bool `json:"public_ip,omitempty"`
	// Whether anyone can access it.
	PublicAccess bool `json:"public_access,omitempty"`
}

// PathAsset is the asset an attack path starts from, when Guardara Sensor lists it.
type PathAsset struct {
	// The asset record.
	ID int64 `json:"id"`
	// The Sensor source.
	SourceID int64 `json:"sourceId"`
	// The resource.
	AssetID string `json:"assetId"`
	// The kind of asset.
	Type string `json:"type"`
	// Its name.
	Name string `json:"name"`
	// How it can be reached.
	Exposure AssetExposure `json:"exposure"`
}

// AttackPath is a chain of findings from an entry point to something worth protecting.
type AttackPath struct {
	// Identifies the path. Use this rather than id to tell paths apart.
	Key string `json:"key"`
	// The finding or check result behind the path.
	ID int64 `json:"id"`
	// The Sensor source. 0 when a scan of a connected account found the path.
	SourceID int64 `json:"sourceId"`
	// The Sensor source's name, or the connected account's name followed by (hosted scan). Just
	// Hosted scan for a derived path.
	SourceName string `json:"sourceName"`
	// The pattern the path follows. One of exposure-to-privilege, privilege-escalation,
	// exposure-without-logging, exposure-to-data, exploitable-exposure, public-writable-store,
	// leaked-credential, public-sensitive-data, ai-data-poisoning, open-ai-gateway.
	Kind string `json:"kind"`
	// The check that found it.
	CheckID string `json:"checkId"`
	// The path in one sentence.
	Title string `json:"title"`
	// Its severity, raised when it reaches sensitive data.
	Severity Severity `json:"severity"`
	// Its severity before sensitive data is counted. For a derived path, that of its worst finding.
	ScannerSeverity Severity `json:"scannerSeverity"`
	// Where the path starts. For a path to data, a colon and the store follow. account when it
	// concerns the whole account.
	Resource string `json:"resource"`
	// The cloud account.
	Account string `json:"account"`
	// The cloud region.
	Region string `json:"region"`
	// Why it is a path.
	Rationale string `json:"rationale"`
	// How to break it.
	Remediation string `json:"remediation"`
	// When it was first reported, in UTC, as YYYY-MM-DD HH:MM:SS.
	FirstSeen string `json:"firstSeen"`
	// When it was last reported, in UTC, as YYYY-MM-DD HH:MM:SS.
	LastSeen string `json:"lastSeen"`
	// The steps of the path in order. Nil when the scanner recorded none.
	Hops []Hop `json:"hops"`
	// The data store an attack path reaches. Nil for other kinds of path.
	Data *DataReached `json:"data"`
	// The asset an attack path starts from, when Guardara Sensor lists it.
	Asset *PathAsset `json:"asset"`
	// The findings that make the path, in groups. Fixing one can break it.
	Links []PathLink `json:"links"`
	// Whether Guardara AI put the path together from separate findings rather than one check
	// reporting it.
	Derived bool `json:"derived"`
}

// BrokenPath is an attack path that a change breaks.
type BrokenPath struct {
	// The path's key.
	Key string `json:"key"`
	// The path in one sentence.
	Title string `json:"title"`
	// Its severity.
	Severity Severity `json:"severity"`
}

// Fix is one change that breaks attack paths.
type Fix struct {
	// Identifies the change.
	Key string `json:"key"`
	// The kind of change. One of remove-exposure, patch-kev, remove-public-access,
	// remove-escalation, require-sign-in, revoke-key.
	Action string `json:"action"`
	// The resource to change.
	Target string `json:"target"`
	// The change in one sentence.
	Title string `json:"title"`
	// How to make it.
	How string `json:"how"`
	// The attack paths it breaks.
	Paths []BrokenPath `json:"paths"`
	// How many of them there are at each severity.
	Severities SeverityCounts `json:"severities"`
	// The paths it breaks, weighted: 10 for critical, 5 for high, 2 for medium, 1 for low.
	Weight int `json:"weight"`
	// Risk points it takes off open findings.
	RiskPoints int `json:"riskPoints"`
}

// Fixes is the changes to make first.
type Fixes struct {
	// How many changes there are in all.
	Total int `json:"total"`
	// The 25 most useful ones, best first.
	Data []Fix `json:"data"`
}

// OperatingSystem is an image's operating system. Nil when there is none.
type OperatingSystem struct {
	// Its id, for example debian.
	ID string `json:"id"`
	// Its version.
	Version *string `json:"version"`
	// Its full name.
	Name *string `json:"name"`
}

// SBOM is the packages in a container image or a checkout, sent by a CI pipeline.
type SBOM struct {
	// The SBOM's id. Pages are in this order.
	ID int64 `json:"id"`
	// The image or repository it describes.
	Name string `json:"name"`
	// A container image or a checkout. One of image, directory.
	Kind string `json:"kind"`
	// An image's operating system. Nil when there is none.
	OS *OperatingSystem `json:"os"`
	// The repository it was built from, as owner/name.
	Repository *string `json:"repository"`
	// The code host.
	ServerURL *string `json:"server_url"`
	// The git ref.
	Ref *string `json:"ref"`
	// The commit.
	CommitSHA *string `json:"commit_sha"`
	// The CI run.
	RunURL *string `json:"run_url"`
	// The image's registry digest.
	ImageDigest *string `json:"image_digest"`
	// The Guardara Sensor version that made it.
	ScannerVersion string `json:"scanner_version"`
	// How many packages it lists.
	ComponentCount int `json:"component_count"`
	// When it was sent.
	CreatedAt time.Time `json:"created_at"`
}

// Package is a package an SBOM lists.
type Package struct {
	// The package type, for example deb or npm.
	Ecosystem string `json:"ecosystem"`
	// The package.
	Name string `json:"name"`
	// Its version.
	Version string `json:"version"`
	// Its package URL.
	PURL string `json:"purl"`
	// The files it was found in.
	FoundIn []string `json:"found_in"`
}

// SBOMDetail is an SBOM with its packages.
type SBOMDetail struct {
	SBOM
	// The packages, in order of purl.
	Packages []Package `json:"packages"`
}

// CheckCounts is a framework's automated checks.
type CheckCounts struct {
	// Checks that pass, and those whose only failures are accepted risks.
	Passed int `json:"passed"`
	// Checks with a result.
	Evaluated int `json:"evaluated"`
	// Checks with a failure covered by an accepted risk.
	Excepted int `json:"excepted"`
	// All its checks.
	Total int `json:"total"`
}

// ControlCounts is a framework's controls by where they stand.
type ControlCounts struct {
	// All its controls.
	Total int `json:"total"`
	// Passed or evidenced.
	Ready int `json:"ready"`
	// Their checks pass.
	Passed int `json:"passed"`
	// A check fails.
	Failed int `json:"failed"`
	// Covered by approved evidence.
	Evidenced int `json:"evidenced"`
	// Evidence is waiting for approval.
	InReview int `json:"inReview"`
	// Has checks but no results yet.
	NoResults int `json:"noResults"`
	// Needs evidence from a person.
	NeedsEvidence int `json:"needsEvidence"`
}

// FrameworkStanding is where your organization stands on one framework.
type FrameworkStanding struct {
	// The framework's key, for example cis:aws.
	Framework string `json:"framework"`
	// Its name.
	Name string `json:"name"`
	// The share of check results that pass. Nil when there are none.
	Posture *int `json:"posture"`
	// Its automated checks.
	Checks CheckCounts `json:"checks"`
	// Its controls by where they stand.
	Controls ControlCounts `json:"controls"`
}

// FindingsFilter narrows /findings. A field left at its zero value is not sent.
type FindingsFilter struct {
	// Only findings with this status.
	Status FindingStatus
	// Only findings of this severity.
	Severity Severity
	// Only findings of this domain, for example cwpp or runtime. See domain in the response for the
	// values.
	Domain string
	// Only findings from this Sensor source (source.id in the response).
	SourceID int64
	// Only findings with at least this risk score. Findings without a score yet are left out.
	MinRisk *int
	// Only records that changed at or after this RFC 3339 time, for example 2026-12-01T00:00:00Z.
	// Use it for incremental syncs.
	UpdatedSince time.Time
}

// CloudChecksFilter narrows /cloud-checks. A field left at its zero value is not sent.
type CloudChecksFilter struct {
	// Only results with this status. One of pass, fail, warning, info.
	Status string
	// Only results from this cloud. One of aws, azure, gcp.
	Provider string
	// Only results of this severity.
	Severity Severity
	// Only records that changed at or after this RFC 3339 time, for example 2026-12-01T00:00:00Z.
	// Use it for incremental syncs.
	UpdatedSince time.Time
}

// IssuesFilter narrows /issues. A field left at its zero value is not sent.
type IssuesFilter struct {
	// Open or resolved issues. One of open, resolved.
	Status string
	// Only issues of this severity.
	Severity Severity
	// true for issues past their due date, false for the others, those without a due date included.
	Overdue *bool
	// Only records that changed at or after this RFC 3339 time, for example 2026-12-01T00:00:00Z.
	// Use it for incremental syncs.
	UpdatedSince time.Time
}

// AttackPathsFilter narrows /attack-paths. A field left at its zero value is not sent.
type AttackPathsFilter struct {
	// Paths with this status. Paths found by scans of connected accounts exist only while open.
	Status FindingStatus
	// Only paths from this Sensor source. Leaves out paths found by scans of connected accounts.
	SourceID int64
}

// FixesFilter narrows /attack-paths/fixes. A field left at its zero value is not sent.
type FixesFilter struct {
	// Only fixes for paths from this Sensor source.
	SourceID int64
}

// SBOMsFilter narrows /sboms. A field left at its zero value is not sent.
type SBOMsFilter struct {
	// Only SBOMs with exactly this name, usually the image or repository.
	Name string
	// Only SBOMs of the image with this registry digest.
	ImageDigest string
}

// ComplianceFilter narrows /compliance. A field left at its zero value is not sent.
type ComplianceFilter struct {
	// Only this framework (framework in the response). Answers 404 if it is not available to the
	// organization.
	Framework string
}
