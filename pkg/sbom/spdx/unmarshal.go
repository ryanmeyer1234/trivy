package spdx

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/package-url/packageurl-go"
	"golang.org/x/xerrors"

	"github.com/aquasecurity/trivy/pkg/digest"
	"github.com/aquasecurity/trivy/pkg/log"
	"github.com/aquasecurity/trivy/pkg/sbom/core"
)

// Local SPDX 2.x document model (subset used by Trivy).
type spdxChecksum struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"checksumValue"`
}

type spdxExternalRef struct {
	Category string `json:"referenceCategory"`
	RefType  string `json:"referenceType"`
	Locator  string `json:"referenceLocator"`
}

type spdxAnnotation struct {
	Comment string `json:"comment"`
}

type spdxFile struct {
	SPDXID    string         `json:"SPDXID"`
	FileName  string         `json:"fileName"`
	Checksums []spdxChecksum `json:"checksums"`
}

type spdxPackage struct {
	SPDXID           string            `json:"SPDXID"`
	Name             string            `json:"name"`
	Version          string            `json:"versionInfo"`
	LicenseDeclared  string            `json:"licenseDeclared"`
	SourceInfo       string            `json:"sourceInfo"`
	ExternalRefs     []spdxExternalRef `json:"externalRefs"`
	Checksums        []spdxChecksum    `json:"checksums"`
	Annotations      []spdxAnnotation  `json:"annotations"`
	AttributionTexts []string          `json:"attributionTexts"`
	Files            []spdxFile        `json:"files"`
}

type spdxRelationship struct {
	SPDXElementID      string `json:"spdxElementId"`
	RelatedSPDXElement string `json:"relatedSpdxElement"`
	Type               string `json:"relationshipType"`
}

type spdxCreationInfo struct {
	Creators []string `json:"creators"`
}

type spdxDocument struct {
	SPDXID        string             `json:"SPDXID"`
	CreationInfo  *spdxCreationInfo  `json:"creationInfo"`
	Packages      []spdxPackage      `json:"packages"`
	Files         []spdxFile         `json:"files"`
	Relationships []spdxRelationship `json:"relationships"`
}

type SPDX struct {
	*core.BOM

	trivySBOM bool
	pkgFiles  map[string]core.File
}

func NewTVDecoder(r io.Reader) *TVDecoder {
	return &TVDecoder{r: r}
}

type TVDecoder struct {
	r io.Reader
}

func (tv *TVDecoder) Decode(_ any) error {
	// Tag-value SPDX input is not supported by this build.
	return xerrors.New("tag-value SPDX input is not supported")
}

func (s *SPDX) UnmarshalJSON(b []byte) error {
	if s.BOM == nil {
		s.BOM = core.NewBOM(core.Options{})
	}

	var doc spdxDocument
	if err := json.Unmarshal(b, &doc); err != nil {
		return xerrors.Errorf("failed to load spdx json: %w", err)
	}

	if err := s.unmarshal(&doc); err != nil {
		return xerrors.Errorf("failed to unmarshal spdx: %w", err)
	}
	return nil
}

func (s *SPDX) unmarshal(doc *spdxDocument) error {
	s.trivySBOM = s.isTrivySBOM(doc)

	if s.pkgFiles == nil {
		s.pkgFiles = make(map[string]core.File)
	}

	// Parse files and find file paths for packages
	s.parseFiles(doc)

	// Convert all SPDX packages into Trivy components
	components, err := s.parsePackages(doc)
	if err != nil {
		return xerrors.Errorf("package parse error: %w", err)
	}

	// Parse relationships and build the dependency graph
	for _, rel := range doc.Relationships {
		if rel.Type == "DESCRIBES" || rel.Type == "DESCRIBE" {
			continue
		}

		compA, ok := components[rel.SPDXElementID]
		if !ok {
			continue
		}
		compB, ok := components[rel.RelatedSPDXElement]
		if !ok {
			continue
		}
		s.BOM.AddRelationship(compA, compB, s.parseRelationshipType(rel.Type))
	}

	return nil
}

func (s *SPDX) parseFiles(doc *spdxDocument) {
	fileMap := make(map[string]spdxFile)
	for _, f := range doc.Files {
		fileMap[f.SPDXID] = f
	}

	for _, rel := range doc.Relationships {
		if rel.Type != "CONTAINS" && rel.Type != "CONTAIN" {
			continue
		}
		if isFile(rel.RelatedSPDXElement) {
			if file, ok := fileMap[rel.RelatedSPDXElement]; ok {
				s.pkgFiles[rel.SPDXElementID] = core.File{
					Path:    file.FileName,
					Digests: s.unmarshalChecksums(file.Checksums),
				}
			}
		}
	}
}

func (s *SPDX) parsePackages(doc *spdxDocument) (map[string]*core.Component, error) {
	var rootID string
	for _, rel := range doc.Relationships {
		if rel.SPDXElementID == "SPDXRef-DOCUMENT" && rel.Type == "DESCRIBES" {
			rootID = rel.RelatedSPDXElement
			break
		}
	}

	components := make(map[string]*core.Component)
	for _, pkg := range doc.Packages {
		component, err := s.parsePackage(pkg)
		if err != nil {
			return nil, xerrors.Errorf("failed to parse package: %w", err)
		}
		components[pkg.SPDXID] = component
		if pkg.SPDXID == rootID {
			component.Root = true
		}
		s.BOM.AddComponent(component)
	}
	return components, nil
}

func (s *SPDX) parsePackage(pkg spdxPackage) (*core.Component, error) {
	var err error
	component := &core.Component{
		Type:    s.parseType(pkg),
		Name:    pkg.Name,
		Version: pkg.Version,
	}

	if component.PkgIdentifier.PURL, err = s.parseExternalReferences(pkg.ExternalRefs); err != nil {
		return nil, xerrors.Errorf("external references error: %w", err)
	}

	if pkg.LicenseDeclared != "NONE" && pkg.LicenseDeclared != "" {
		component.Licenses = strings.Split(pkg.LicenseDeclared, ",")
	}

	const sourcePackagePrefix = "built package from"
	if strings.HasPrefix(pkg.SourceInfo, sourcePackagePrefix) {
		srcPkgName := strings.TrimPrefix(pkg.SourceInfo, fmt.Sprintf("%s: ", sourcePackagePrefix))
		component.SrcName, component.SrcVersion, _ = strings.Cut(srcPkgName, " ")
	}

	var file core.File
	if f, ok := s.pkgFiles[pkg.SPDXID]; ok {
		file = f
	} else if len(pkg.Files) > 0 {
		spdxFile := pkg.Files[0]
		file = core.File{
			Path:    spdxFile.FileName,
			Digests: s.unmarshalChecksums(spdxFile.Checksums),
		}
	} else if len(pkg.Checksums) > 0 {
		file.Digests = s.unmarshalChecksums(pkg.Checksums)
	}
	if !file.IsEmpty() {
		component.Files = append(component.Files, file)
	}

	var props []string
	if len(pkg.Annotations) > 0 {
		for _, annotation := range pkg.Annotations {
			props = append(props, annotation.Comment)
		}
	} else if len(pkg.AttributionTexts) > 0 {
		props = append(props, pkg.AttributionTexts...)
	}
	for _, prop := range props {
		k, v, ok := strings.Cut(prop, ": ")
		if !ok {
			continue
		}
		component.Properties = append(component.Properties, core.Property{Name: k, Value: v})
	}

	if s.trivySBOM && component.Type == core.TypeApplication && pkg.SourceInfo != "" {
		component.Name = pkg.SourceInfo
		component.Properties = append(component.Properties, core.Property{
			Name:  core.PropertyType,
			Value: pkg.Name,
		})
	}

	return component, nil
}

func (s *SPDX) unmarshalChecksums(checksums []spdxChecksum) []digest.Digest {
	if checksums == nil {
		return nil
	}
	var digests []digest.Digest
	for _, h := range checksums {
		var alg digest.Algorithm
		switch h.Algorithm {
		case "SHA1":
			alg = digest.SHA1
		case "SHA256":
			alg = digest.SHA256
		case "SHA512":
			alg = digest.SHA512
		case "MD5":
			alg = digest.MD5
		default:
			log.Warn("Unsupported hash algorithm", log.String("algorithm", h.Algorithm))
			continue
		}
		digests = append(digests, digest.NewDigestFromString(alg, h.Value))
	}
	return digests
}

func (s *SPDX) parseType(pkg spdxPackage) core.ComponentType {
	switch {
	case strings.HasPrefix(pkg.SPDXID, "SPDXRef-OperatingSystem"):
		return core.TypeOS
	case strings.HasPrefix(pkg.SPDXID, "SPDXRef-Application"):
		return core.TypeApplication
	case strings.HasPrefix(pkg.SPDXID, "SPDXRef-Package"):
		return core.TypeLibrary
	default:
		return core.TypeLibrary
	}
}

func (s *SPDX) parseRelationshipType(rel string) core.RelationshipType {
	switch rel {
	case "DESCRIBES":
		return core.RelationshipDescribes
	case "CONTAINS", "CONTAIN":
		return core.RelationshipContains
	case "DEPENDS_ON":
		return core.RelationshipDependsOn
	default:
		return core.RelationshipContains
	}
}

func (s *SPDX) parseExternalReferences(refs []spdxExternalRef) (*packageurl.PackageURL, error) {
	for _, ref := range refs {
		if ref.RefType != "purl" || ref.Category != "PACKAGE-MANAGER" {
			continue
		}
		packageURL, err := packageurl.FromString(ref.Locator)
		if err != nil {
			return nil, xerrors.Errorf("failed to parse purl from string: %w", err)
		}
		return &packageURL, nil
	}
	return nil, nil
}

func (s *SPDX) isTrivySBOM(doc *spdxDocument) bool {
	if doc == nil || doc.CreationInfo == nil || doc.CreationInfo.Creators == nil {
		return false
	}
	for _, c := range doc.CreationInfo.Creators {
		// Creators are formatted like "Tool: trivy-0.x.y"
		if strings.HasPrefix(c, "Tool: trivy") || strings.HasPrefix(c, "Tool:trivy") {
			return true
		}
	}
	return false
}

func isFile(elementID string) bool {
	return strings.HasPrefix(elementID, "SPDXRef-File")
}
