# VMS Unified CVE Schema Strategy

## Tổng quan

Tài liệu này mô tả chiến lược tạo và vận hành một schema thống nhất (gọi là
"VMS Schema") để lưu trữ CVE được tổng hợp từ nhiều nguồn khác nhau. VMS Schema
chuẩn hóa (normalize) và loại bỏ trùng lặp (deduplicate), giữ lại đầy đủ ngữ
cảnh và nguồn gốc dữ liệu (provenance) nhằm phục vụ tra cứu và phân tích.

- Nguồn đầu vào có thể bao gồm: CVE.org, NVD, Vendor Knowledge Base (advisories,
  bulletins), CISA (KEV), và các danh mục/nguồn khác.
- Hiện tại, giai đoạn thử nghiệm tập trung vào 2 nguồn: CVE.org và NVD, đảm bảo
  tương thích tròn vẹn trước khi mở rộng.

Đối chiếu trực tiếp trong tài liệu này sử dụng:
- **CVE.org Schema**: CVE Record Format (v5.2.0) – record submission format
- **NVD Schema**: NVD Vulnerability Data API (v2.2.3) – API response format

Schema JSON tham chiếu: `schemas/unified.schema.json`.

## Phạm vi & Nguồn

- CVE.org: nhận diện CVE, trạng thái, mô tả đa ngôn ngữ, affected, remediation,
  timeline, credits, taxonomy,…
- NVD: CVSS, CPE/configurations, vendorComments, đánh giá/evaluator, cisa-*
  mở rộng.
- CISA KEV: thông tin “Known Exploited”, ngày thêm KEV, hạn hành động, hành
  động yêu cầu, tên lỗ hổng (mapping vào khối `cisa.*`).
- Vendor Knowledge Base: advisories, workarounds, solutions, references, tags,
  có thể bổ sung vào `remediation.*`, `references`, `vendorComments` hoặc
  `additionalSources` (khi chưa có field chuẩn hóa).

Giai đoạn hiện tại: triển khai đầy đủ CVE.org + NVD; chuẩn bị sẵn các trường
`cisa.*`, `vendorComments`, `additionalSources` cho việc mở rộng.

## Mục tiêu

1. **Bao hàm đa nguồn**: Bao phủ thông tin chính từ CVE.org, NVD, Vendor KB,
   CISA KEV,… với khả năng mở rộng.
2. **Tương thích ngược**: Map được từ từng nguồn về VMS Schema mà không mất dữ
   liệu quan trọng.
3. **Deduplication**: Loại bỏ trùng lặp ở cấp field/entry, hợp nhất thông tin có
   xung đột theo chính sách rõ ràng.
4. **Normalization**: Chuẩn hóa cấu trúc, đặt tên, kiểu dữ liệu, pattern.
5. **Provenance**: Lưu vết nguồn gốc/độ tin cậy ở cấp record/field để truy xuất
   nguồn và audit.
6. **Extensibility**: Thiết kế mở để cắm thêm adapter nguồn mới mà không phá vỡ
   tương thích.

## Provenance & Chính sách hợp nhất

- Cấp record: lưu `source.identifier`, `source.assignerOrgId`, `source.provider`
  (CVE.org/NVD) và `dates.*` như trong `schemas/unified.schema.json`.
- Cấp field: khi nhiều nguồn cùng cung cấp giá trị, áp dụng “ownership matrix”
  và ưu tiên theo ngữ nghĩa:
  - `id/state/dates`: ưu tiên CVE.org (nguồn gốc CVE), fallback NVD.
  - `metrics (CVSS)`: ưu tiên NVD làm “Primary”, giữ metric từ nguồn khác là
    “Secondary” (hợp nhất theo `version + vectorString`).
  - `affected/cpe`: hợp nhất cấu trúc CPE NVD với thông tin sản phẩm từ CVE.org;
    chuẩn hóa CPE 2.3; gộp ranges.
  - `remediation` (solutions/workarounds): Vendor KB (nếu có) được ưu tiên cho
    tính cập nhật; CVE.org bổ sung.
  - `known-exploited`: CISA KEV là nguồn authority (map vào `cisa.*`).
- Bảo toàn dữ liệu gốc chưa map tốt bằng `additionalSources[]` để không mất dữ
  liệu trong các giai đoạn đầu tích hợp.

Ghi chú: Hiện VMS Schema chưa đưa “provenance theo field” thành cấu trúc bắt
buộc trong JSON Schema, nhưng có thể thêm nhẹ dưới dạng mở rộng trong
`additionalSources` hoặc `tags` theo nhu cầu vận hành.

## Phân tích so sánh chi tiết (Pilot: CVE.org + NVD)

### 1. Cấu trúc Root Level

#### CVE.org
- Record format với `oneOf` cho Published/Rejected states
- Fields: `dataType`, `dataVersion`, `cveMetadata`, `containers`
- Container-based structure (CNA/ADP)

#### NVD
- API response format với pagination
- Fields: `resultsPerPage`, `startIndex`, `totalResults`, `format`, `version`, `timestamp`, `vulnerabilities`
- Flat structure

#### Strategy
- **VMS Schema**: Hỗ trợ cả record format và API response format.
- Sử dụng `oneOf` để hỗ trợ cả hai use cases; tách biệt API wrapper và core CVE
  record; giữ tương thích với `schemas/unified.schema.json`.

### 2. CVE Identification

| Field | CVE.org | NVD | Unified Strategy |
|-------|---------|-----|------------------|
| CVE ID | `cveMetadata.cveId` | `id` | `id` (root level) |
| Pattern | `^CVE-[0-9]{4}-[0-9]{4,19}$` | `^CVE-[0-9]{4}-[0-9]{4,}$` | `^CVE-[0-9]{4}-[0-9]{4,19}$` (stricter) |
| Source | `cveMetadata.assignerOrgId` | `sourceIdentifier` | `source` object |
| State | `cveMetadata.state` | `vulnStatus` | `state` (enum) |

**Mapping Rules**:
- `cve.org.cveMetadata.cveId` → `unified.id`
- `nvd.id` → `unified.id`
- `cve.org.cveMetadata.assignerOrgId` → `unified.source.assignerOrgId`
- `nvd.sourceIdentifier` → `unified.source.identifier`
- `cve.org.cveMetadata.state` → `unified.state`
- `nvd.vulnStatus` → `unified.state` (mapping required)

### 3. Timestamps

| Field | CVE.org | NVD | Unified Strategy |
|-------|---------|-----|------------------|
| Published | `cveMetadata.datePublished` | `published` | `dates.published` |
| Last Modified | `cveMetadata.dateUpdated` | `lastModified` | `dates.lastModified` |
| Reserved | `cveMetadata.dateReserved` | - | `dates.reserved` |
| Assigned | `containers.cna.dateAssigned` | - | `dates.assigned` |
| Public | `containers.cna.datePublic` | - | `dates.public` |
| Rejected | `cveMetadata.dateRejected` | - | `dates.rejected` |

**Mapping Rules**:
- Tất cả timestamps → `dates` object
- Normalize format: RFC3339/ISO8601 với timezone
- `nvd.published` → `unified.dates.published`
- `nvd.lastModified` → `unified.dates.lastModified`

### 4. Descriptions

| Field | CVE.org | NVD | Unified Strategy |
|-------|---------|-----|------------------|
| Structure | `description` object với `supportingMedia` | `lang_string` object | `description` object (enhanced) |
| Language | BCP 47 pattern | String (no pattern) | BCP 47 pattern (stricter) |
| Value | 1-4096 chars | Max 4096 chars | 1-4096 chars |
| Supporting Media | Yes (array) | No | Yes (optional) |
| English Required | Yes | No | Yes (required) |

**Mapping Rules**:
- `cve.org.descriptions` → `unified.descriptions` (direct mapping)
- `nvd.descriptions` → `unified.descriptions` (add `supportingMedia: []` if missing)
- Normalize language codes to BCP 47 format
- Ensure at least one English description

**Deduplication**:
- Merge descriptions by language code
- Keep highest quality description (prefer cve.org if available)

### 5. References

| Field | CVE.org | NVD | Unified Strategy |
|-------|---------|-----|------------------|
| URL | `url` (required) | `url` (required) | `url` (required) |
| Name | `name` (optional) | - | `name` (optional) |
| Tags | `tags` (enum + custom) | `tags` (strings) | `tags` (enum + custom) |
| Source | - | `source` (optional) | `source` (optional) |

**Mapping Rules**:
- `cve.org.references` → `unified.references` (direct mapping)
- `nvd.references` → `unified.references` (add `name: null` if missing)
- Normalize tags: use enum values from cve.org, allow custom tags with `x_` prefix
- `nvd.references[].source` → `unified.references[].source`

**Deduplication**:
- Deduplicate by URL (case-insensitive)
- Merge tags from both sources
- Keep `name` from cve.org if available, otherwise null

### 6. Metrics (CVSS)

| Field | CVE.org | NVD | Unified Strategy |
|-------|---------|-----|------------------|
| Structure | Array of metric objects | Object with version arrays | Unified array structure |
| Source | In scenarios | Required field | Required field |
| Type | - | Primary/Secondary | Primary/Secondary |
| Scenarios | Yes | No | Yes (optional) |
| Versions | v2.0, v3.0, v3.1, v4.0 | v2.0, v3.0, v3.1, v4.0 | All versions |

**Mapping Rules**:
- `cve.org.metrics` → `unified.metrics` (add `source: "cve.org"`, `type: "Primary"` if missing)
- `nvd.metrics.cvssMetricV2` → `unified.metrics` (transform array items)
- `nvd.metrics.cvssMetricV30` → `unified.metrics` (transform array items)
- `nvd.metrics.cvssMetricV31` → `unified.metrics` (transform array items)
- `nvd.metrics.cvssMetricV40` → `unified.metrics` (transform array items)

**Normalization**:
- Transform NVD structure: `metrics.cvssMetricV31[0]` → `metrics[{version: "3.1", ...}]`
- Add `source` field to all metrics
- Add `type` field (default: "Primary")
- Preserve `scenarios` from cve.org
- External CVSS schema references should be resolved to inline definitions

**Deduplication**:
- Group by CVSS version and vector string
- Keep Primary over Secondary
- Merge scenarios if different
- Prefer NVD source for scores (NVD evaluates scores)

### 7. Problem Types / Weaknesses

| Field | CVE.org | NVD | Unified Strategy |
|-------|---------|-----|------------------|
| Name | `problemTypes` | `weaknesses` | `weaknesses` (unified name) |
| Structure | Descriptions with CWE ID | Source, type, description | Unified structure |
| CWE ID | Pattern validated | String (no validation) | Pattern validated |
| Source | - | Required | Required (optional for cve.org) |

**Mapping Rules**:
- `cve.org.problemTypes` → `unified.weaknesses`
- `nvd.weaknesses` → `unified.weaknesses`
- Extract CWE ID from `cve.org.problemTypes[].descriptions[].cweId`
- Extract CWE ID from `nvd.weaknesses[].type` (if matches CWE pattern)

**Normalization**:
- Normalize CWE ID format: `CWE-79` or `79` → `CWE-79`
- Validate CWE ID pattern: `^CWE-[1-9][0-9]*$`
- Merge descriptions by CWE ID
- Add `source` field (default: "cve.org" or "nvd")

**Deduplication**:
- Group by CWE ID (normalized)
- Merge descriptions from both sources
- Keep source attribution

### 8. Affected Products

| Field | CVE.org | NVD | Unified Strategy |
|-------|---------|-----|------------------|
| Structure | `affected` array với `product` objects | `configurations` array với CPE | Unified structure |
| Product Info | vendor/product, packageName | - | Support both |
| CPE | `cpes` array, `cpeApplicability` | `configurations` với CPE match | Unified CPE structure |
| Versions | Complex version ranges | Version ranges in CPE | Support both |

**Mapping Rules**:
- `cve.org.affected` → `unified.affected.products`
- `cve.org.cpeApplicability` → `unified.affected.cpeApplicability`
- `nvd.configurations` → `unified.affected.configurations` (CPE-based)

**Normalization**:
- Convert NVD configurations to cve.org CPE applicability format
- Preserve product information from cve.org
- Merge CPE information from both sources
- Normalize CPE format (prefer CPE 2.3)

**Deduplication**:
- Group products by vendor/product or packageName
- Merge version ranges
- Deduplicate CPE entries
- Keep most comprehensive product information

### 9. Configurations

| Field | CVE.org | NVD | Unified Strategy |
|-------|---------|-----|------------------|
| Meaning | Configurations for exploiting | CPE applicability | Separate fields |
| Structure | `description` array | CPE applicability | Keep separate |

**Strategy**:
- `cve.org.configurations` → `unified.remediation.configurations` (descriptions)
- `nvd.configurations` → `unified.affected.configurations` (CPE)
- Keep both as they serve different purposes

### 10. Tags

| Field | CVE.org | NVD | Unified Strategy |
|-------|---------|-----|------------------|
| Location | `containers.cna.tags`, `containers.adp.tags` | `cveTags` array | `tags` array |
| Structure | String array | Object with source | Unified with source |
| Enum Values | 3 values + custom | 3 values | Same 3 values + custom |
| Source | Implied from container | Explicit | Explicit |

**Mapping Rules**:
- `cve.org.containers.cna.tags` → `unified.tags` (add `source: "cna"`)
- `cve.org.containers.adp.tags` → `unified.tags` (add `source: "adp"`)
- `nvd.cveTags` → `unified.tags` (preserve source)

**Normalization**:
- Unified structure: `{source: string, tags: string[]}`
- Validate enum values
- Allow custom tags with `x_` prefix

**Deduplication**:
- Group by source
- Merge tags from same source
- Keep unique tags per source

### 11. NVD-Specific Fields

| Field | NVD | Unified Strategy |
|-------|-----|------------------|
| Evaluator Comment | `evaluatorComment` | `evaluation.comment` (optional) |
| Evaluator Solution | `evaluatorSolution` | `evaluation.solution` (optional) |
| Evaluator Impact | `evaluatorImpact` | `evaluation.impact` (optional) |
| CISA Exploit Add | `cisaExploitAdd` | `cisa.exploitAdd` (optional) |
| CISA Action Due | `cisaActionDue` | `cisa.actionDue` (optional) |
| CISA Required Action | `cisaRequiredAction` | `cisa.requiredAction` (optional) |
| CISA Vulnerability Name | `cisaVulnerabilityName` | `cisa.vulnerabilityName` (optional) |
| Vendor Comments | `vendorComments` | `vendorComments` (array, optional) |

**Mapping Rules**:
- `nvd.evaluatorComment` → `unified.evaluation.comment`
- `nvd.evaluatorSolution` → `unified.evaluation.solution`
- `nvd.evaluatorImpact` → `unified.evaluation.impact`
- `nvd.cisaExploitAdd` → `unified.cisa.exploitAdd`
- `nvd.cisaActionDue` → `unified.cisa.actionDue`
- `nvd.cisaRequiredAction` → `unified.cisa.requiredAction`
- `nvd.cisaVulnerabilityName` → `unified.cisa.vulnerabilityName`
- `nvd.vendorComments` → `unified.vendorComments` (direct mapping)

**Strategy**:
- Group NVD evaluator fields into `evaluation` object
- Group CISA fields into `cisa` object for better organization
- Preserve vendor comments structure from NVD
- All fields are optional as they are NVD-specific additions

**Vendor Comments Structure**:
- Preserve NVD structure: `{organization: string, comment: string, lastModified: string}`
- Required fields: `organization`, `comment`, `lastModified`
- Format: `lastModified` as RFC3339 date-time

### 12. CVE.org-Specific Fields

| Field | CVE.org | Unified Strategy |
|-------|---------|------------------|
| Title | `containers.cna.title` | `title` (optional) |
| Impacts | `containers.cna.impacts` | `impacts` (array, optional) |
| Configurations (desc) | `containers.cna.configurations` | `remediation.configurations` (optional) |
| Workarounds | `containers.cna.workarounds` | `remediation.workarounds` (optional) |
| Solutions | `containers.cna.solutions` | `remediation.solutions` (optional) |
| Exploits | `containers.cna.exploits` | `remediation.exploits` (optional) |
| Timeline | `containers.cna.timeline` | `timeline` (array, optional) |
| Credits | `containers.cna.credits` | `credits` (array, optional) |
| Source | `containers.cna.source` | `source.discovery` (optional) |
| Taxonomy Mappings | `containers.cna.taxonomyMappings` | `taxonomyMappings` (array, optional) |

**Mapping Rules**:
- `cve.org.containers.cna.title` → `unified.title`
- `cve.org.containers.cna.impacts` → `unified.impacts`
- `cve.org.containers.cna.configurations` → `unified.remediation.configurations`
- `cve.org.containers.cna.workarounds` → `unified.remediation.workarounds`
- `cve.org.containers.cna.solutions` → `unified.remediation.solutions`
- `cve.org.containers.cna.exploits` → `unified.remediation.exploits`
- `cve.org.containers.cna.timeline` → `unified.timeline`
- `cve.org.containers.cna.credits` → `unified.credits`
- `cve.org.containers.cna.source` → `unified.source.discovery`
- `cve.org.containers.cna.taxonomyMappings` → `unified.taxonomyMappings`

**Strategy**:
- Group remediation-related fields (configurations, workarounds, solutions, exploits) into `remediation` object
- Preserve impacts structure from cve.org
- Preserve timeline structure (time, lang, value)
- Preserve credits structure (lang, value, user, type)
- Preserve taxonomy mappings structure
- All fields are optional as they are cve.org-specific

**Impacts Structure**:
- Preserve cve.org structure: `{capecId?: string, descriptions: array}`
- CAPEC ID pattern: `^CAPEC-[1-9][0-9]{0,4}$`
- Descriptions array with lang/value

**Timeline Structure**:
- Preserve cve.org structure: `{time: timestamp, lang: string, value: string}`
- Required fields: `time`, `lang`, `value`

**Credits Structure**:
- Preserve cve.org structure: `{lang: string, value: string, user?: uuid, type?: enum}`
- Required fields: `lang`, `value`
- Type enum: `finder`, `reporter`, `analyst`, `coordinator`, etc.

**Taxonomy Mappings Structure**:
- Preserve cve.org structure: `{taxonomyName: string, taxonomyVersion?: string, taxonomyRelations: array}`
- Required fields: `taxonomyName`, `taxonomyRelations`
- Examples: ATT&CK, D3FEND, CWE, CVSS

### 13. API Response Wrapper

| Field | NVD API | Unified Strategy |
|-------|---------|------------------|
| Results Per Page | `resultsPerPage` | `api.resultsPerPage` (for API responses) |
| Start Index | `startIndex` | `api.startIndex` (for API responses) |
| Total Results | `totalResults` | `api.totalResults` (for API responses) |
| Format | `format` | `api.format` (for API responses) |
| Version | `version` | `api.version` (for API responses) |
| Timestamp | `timestamp` | `api.timestamp` (for API responses) |

**Strategy**:
- Unified schema hỗ trợ cả record format và API response format
- Sử dụng `oneOf` để phân biệt:
  - Record format: Core CVE record structure
  - API response format: Wrapper với pagination + array of CVE records
- API wrapper fields chỉ có trong API response format, không có trong record format

### 14. Container Structure (CVE.org)

| Field | CVE.org | Unified Strategy |
|-------|---------|------------------|
| CNA Container | `containers.cna` | Flatten to root level |
| ADP Containers | `containers.adp` | `additionalSources` (array, optional) |
| Provider Metadata | `containers.cna.providerMetadata` | `source.provider` (for CNA) |
| Provider Metadata (ADP) | `containers.adp[].providerMetadata` | `additionalSources[].provider` |

**Mapping Rules**:
- `cve.org.containers.cna.*` → `unified.*` (flatten CNA container to root)
- `cve.org.containers.adp[]` → `unified.additionalSources[]`
- `cve.org.containers.cna.providerMetadata` → `unified.source.provider`
- `cve.org.containers.adp[].providerMetadata` → `unified.additionalSources[].provider`

**Strategy**:
- Flatten CNA container structure để đơn giản hóa unified schema
- Preserve ADP containers as `additionalSources` array
- Merge provider metadata into source object structure
- CNA là primary source, ADP là additional sources

### 15. Product Information (Affected Products)

#### Product Structure
| Field | CVE.org | NVD | Unified Strategy |
|-------|---------|-----|------------------|
| Vendor | `affected[].vendor` | - | `affected.products[].vendor` |
| Product | `affected[].product` | - | `affected.products[].product` |
| Package Name | `affected[].packageName` | - | `affected.products[].packageName` |
| Collection URL | `affected[].collectionURL` | - | `affected.products[].collectionURL` |
| CPEs | `affected[].cpes` | - | `affected.products[].cpes` |
| Versions | `affected[].versions` | - | `affected.products[].versions` |
| Modules | `affected[].modules` | - | `affected.products[].modules` |
| Platforms | `affected[].platforms` | - | `affected.products[].platforms` |
| Repo | `affected[].repo` | - | `affected.products[].repo` |
| Package URL | `affected[].packageURL` | - | `affected.products[].packageURL` |

#### CPE Applicability
| Field | CVE.org | NVD | Unified Strategy |
|-------|---------|-----|------------------|
| CPE Match | `cpeApplicability[].nodes` | `configurations[].nodes` | `affected.cpeApplicability` |
| Match Criteria ID | `cpe_match.matchCriteriaId` (optional) | `cpe_match.matchCriteriaId` (required) | `affected.cpeApplicability[].matches[].matchCriteriaId` (optional) |
| Version Ranges | `cpe_match.version*` | `cpe_match.version*` | Unified version range structure |

**Mapping Rules**:
- `cve.org.affected[]` → `unified.affected.products[]` (direct mapping)
- `cve.org.cpeApplicability[]` → `unified.affected.cpeApplicability[]`
- `nvd.configurations[]` → `unified.affected.cpeApplicability[]` (convert format)
- `nvd.configurations[].nodes[].cpeMatch[]` → `unified.affected.cpeApplicability[].matches[]`

**Normalization**:
- Convert NVD configurations structure to cve.org CPE applicability format
- Make `matchCriteriaId` optional in unified schema (required in NVD, optional in cve.org)
- Preserve version range fields: `versionStartExcluding`, `versionStartIncluding`, `versionEndExcluding`, `versionEndIncluding`
- Normalize CPE format to CPE 2.3 when possible
- Preserve operator and negate flags from both schemas

**Deduplication**:
- Group products by vendor/product combination or packageName
- Merge version ranges for same products
- Deduplicate CPE entries
- Keep most comprehensive product information (prefer cve.org if available)

## Unified Schema Structure

### Root Level Structure

VMS Schema hỗ trợ hai format:

#### 1. Record Format (Core CVE Record)
```json
{
  "id": "CVE-2024-0001",
  "state": "PUBLISHED",
  "dataVersion": "5.2.0",
  "source": {
    "assignerOrgId": "uuid",
    "identifier": "string",
    "provider": {
      "orgId": "uuid",
      "shortName": "string",
      "dateUpdated": "timestamp"
    },
    "discovery": { /* source information */ }
  },
  "dates": {
    "published": "timestamp",
    "lastModified": "timestamp",
    "reserved": "timestamp",
    "assigned": "timestamp",
    "public": "timestamp",
    "rejected": "timestamp"
  },
  "descriptions": [ /* array of descriptions */ ],
  "references": [ /* array of references */ ],
  "metrics": [ /* array of CVSS metrics */ ],
  "weaknesses": [ /* array of weaknesses */ ],
  "affected": {
    "products": [ /* array of products */ ],
    "cpeApplicability": [ /* CPE applicability */ ]
  },
  "remediation": {
    "configurations": [ /* array of descriptions */ ],
    "workarounds": [ /* array of descriptions */ ],
    "solutions": [ /* array of descriptions */ ],
    "exploits": [ /* array of descriptions */ ]
  },
  "tags": [ /* array of tag objects */ ],
  "title": "string",
  "impacts": [ /* array of impacts */ ],
  "timeline": [ /* array of timeline events */ ],
  "credits": [ /* array of credits */ ],
  "taxonomyMappings": [ /* array of taxonomy mappings */ ],
  "evaluation": {
    "comment": "string",
    "solution": "string",
    "impact": "string"
  },
  "cisa": {
    "exploitAdd": "date",
    "actionDue": "date",
    "requiredAction": "string",
    "vulnerabilityName": "string"
  },
  "vendorComments": [ /* array of vendor comments */ ],
  "additionalSources": [ /* array of ADP/vendor sources, giữ dữ liệu gốc khi chưa map */ ]
}
```

#### 2. API Response Format (Wrapper)
```json
{
  "api": {
    "resultsPerPage": 20,
    "startIndex": 0,
    "totalResults": 100,
    "format": "JSON",
    "version": "2.2.3",
    "timestamp": "timestamp"
  },
  "records": [ /* array of CVE records */ ]
}
```

### Field Categories

1. **Identification**: `id`, `state`, `dataVersion`, `source`
2. **Timestamps**: `dates` object
3. **Content**: `descriptions`, `references`, `title`
4. **Scoring**: `metrics` array
5. **Classification**: `weaknesses`, `impacts`, `taxonomyMappings`
6. **Affected**: `affected.products`, `affected.cpeApplicability`
7. **Remediation**: `remediation.*`
8. **Metadata**: `tags`, `timeline`, `credits`
9. **Evaluation**: `evaluation.*`, `cisa.*`, `vendorComments`
10. **Additional**: `additionalSources`

## Implementation Strategy

### Phase 1: Schema Definition
1. Define unified schema structure với `oneOf` cho record/API formats
2. Define all field structures với proper types và constraints
3. Include validation rules từ cả hai schemas
4. Resolve external CVSS schema references to inline definitions

### Phase 2: Mapping Implementation (Adapters)
- Thiết kế adapter theo giao diện chung: `parse → map → normalize → score`
- Adapter hiện có: CVE.org, NVD
- Adapter kế tiếp: CISA KEV, Vendor KB (từng nhà cung cấp)
- Handle field transformations/normalizations, sinh `tags` theo nguồn
- Implement deduplication logic theo ownership matrix

### Phase 3: Validation
1. Validate unified schema với JSON Schema validator
2. Test mapping functions với sample data từ cả hai sources
3. Verify all fields are correctly mapped
4. Test edge cases và error handling

### Phase 4: Documentation
1. Document mapping rules chi tiết
2. Provide examples cho mỗi mapping scenario
3. Document validation rules
4. Create migration guides

## Kế hoạch mở rộng nguồn

### CISA KEV → VMS
- `knownExploited`: suy ra `true` nếu có `cisa.exploitAdd`
- `dateAdded` → `cisa.exploitAdd`
- `dueDate`/`actionDue` → `cisa.actionDue`
- `requiredAction` → `cisa.requiredAction`
- `vulnerabilityName` → `cisa.vulnerabilityName`

### Vendor Knowledge Base → VMS
- Advisory URLs → `references[]` (source: vendor)
- Workarounds/Solutions → `remediation.workarounds/solutions`
- Vendor statements/notes → `vendorComments[]`
- Phần dữ liệu đặc thù → `additionalSources[]` (tạm thời, trước khi chuẩn hóa)

## Validation Rules

### Required Fields (Record Format)
- `id`: CVE identifier (required)
- `state`: Enum (required)
- `descriptions`: Array với ít nhất 1 item, phải có English (required)
- `references`: Array với ít nhất 1 item (required for published)
- `source`: Object với `assignerOrgId` (required)

### Optional Fields
- Tất cả các fields khác là optional để hỗ trợ cả hai schemas
- NVD có thể không có một số fields từ cve.org
- cve.org có thể không có một số fields từ NVD

### Pattern Validations
- CVE ID: `^CVE-[0-9]{4}-[0-9]{4,19}$` (stricter pattern)
- Language: BCP 47 pattern (stricter)
- CWE ID: `^CWE-[1-9][0-9]*$`
- CAPEC ID: `^CAPEC-[1-9][0-9]{0,4}$`
- UUID: Version 4 UUID pattern
- CPE: CPE 2.3 format pattern
- CVSS Vector: Version-specific patterns

### Array Constraints
- `descriptions`: MinItems: 1, must contain English
- `references`: MinItems: 1 (for published records)
- `metrics`: UniqueItems: true (by version + vector)
- `weaknesses`: UniqueItems: true (by CWE ID)
- `affected.products`: UniqueItems: true
- `tags`: UniqueItems: true (by source + tag)

### String Length Constraints
- Description value: 1-4096 chars
- Reference URL: 1-2048 chars
- Title: 1-256 chars
- Vendor: 1-512 chars
- Product: 1-2048 chars

## Deduplication Strategy

### Descriptions
- Group by language code
- Keep highest quality (prefer cve.org if available)
- Merge supporting media

### References
- Deduplicate by URL (case-insensitive)
- Merge tags from both sources
- Keep name from cve.org if available

### Metrics
- Group by CVSS version + vector string
- Keep Primary over Secondary
- Merge scenarios if different
- Prefer NVD source for scores (NVD evaluates)

### Weaknesses
- Group by CWE ID (normalized)
- Merge descriptions from both sources
- Keep source attribution

### Products
- Group by vendor/product or packageName
- Merge version ranges
- Deduplicate CPE entries
- Keep most comprehensive information

### Tags
- Group by source
- Merge tags from same source
- Keep unique tags per source

## Pilot Scope (CVE.org + NVD)

- Triển khai đủ mapping, normalization, dedup cho 2 nguồn.
- Đảm bảo các trường `cisa.*`, `vendorComments`, `additionalSources` hoạt động như
  "điểm neo" cho mở rộng nguồn (không bắt buộc trong pilot).
- Chỉ số chất lượng: tỉ lệ parse thành công, số field hợp nhất theo kỳ vọng, số
  xung đột còn lại cần chính sách bổ sung.

## Migration Examples

### Example 1: Mapping from cve.org
```json
// Input: cve.org format
{
  "dataType": "CVE_RECORD",
  "dataVersion": "5.2.0",
  "cveMetadata": {
    "cveId": "CVE-2024-0001",
    "assignerOrgId": "uuid",
    "state": "PUBLISHED",
    "datePublished": "2024-01-01T00:00:00Z"
  },
  "containers": {
    "cna": {
      "providerMetadata": { "orgId": "uuid" },
      "descriptions": [
        { "lang": "en", "value": "Description" }
      ],
      "affected": [
        { "vendor": "Vendor", "product": "Product" }
      ],
      "references": [
        { "url": "https://example.com" }
      ]
    }
  }
}

// Output: Unified format
{
  "id": "CVE-2024-0001",
  "state": "PUBLISHED",
  "dataVersion": "5.2.0",
  "source": {
    "assignerOrgId": "uuid",
    "provider": { "orgId": "uuid" }
  },
  "dates": {
    "published": "2024-01-01T00:00:00Z"
  },
  "descriptions": [
    { "lang": "en", "value": "Description", "supportingMedia": [] }
  ],
  "affected": {
    "products": [
      { "vendor": "Vendor", "product": "Product" }
    ]
  },
  "references": [
    { "url": "https://example.com", "name": null, "tags": [], "source": null }
  ]
}
```

### Example 2: Mapping from NVD
```json
// Input: NVD format
{
  "cve": {
    "id": "CVE-2024-0001",
    "sourceIdentifier": "cve@mitre.org",
    "vulnStatus": "Analyzed",
    "published": "2024-01-01T00:00:00Z",
    "lastModified": "2024-01-02T00:00:00Z",
    "descriptions": [
      { "lang": "en", "value": "Description" }
    ],
    "references": [
      { "url": "https://example.com", "source": "nvd" }
    ],
    "metrics": {
      "cvssMetricV31": [
        {
          "source": "nvd@nist.gov",
          "type": "Primary",
          "cvssData": { "version": "3.1", "vectorString": "CVSS:3.1/..." }
        }
      ]
    }
  }
}

// Output: Unified format
{
  "id": "CVE-2024-0001",
  "state": "PUBLISHED", // mapped from "Analyzed"
  "source": {
    "identifier": "cve@mitre.org",
    "provider": null
  },
  "dates": {
    "published": "2024-01-01T00:00:00Z",
    "lastModified": "2024-01-02T00:00:00Z"
  },
  "descriptions": [
    { "lang": "en", "value": "Description", "supportingMedia": [] }
  ],
  "references": [
    { "url": "https://example.com", "name": null, "tags": [], "source": "nvd" }
  ],
  "metrics": [
    {
      "version": "3.1",
      "vectorString": "CVSS:3.1/...",
      "source": "nvd@nist.gov",
      "type": "Primary",
      "scenarios": []
    }
  ]
}
```

## Conclusion

VMS unified schema strategy cung cấp một cách tiếp cận toàn diện để hợp nhất dữ
liệu CVE từ nhiều nguồn và hiện đang ưu tiên 2 nguồn nòng cốt:
- **CVE.org Schema**: Record submission format với rich metadata
- **NVD Schema**: API response format với NVD-specific evaluations

### Key Achievements
1. **Comprehensive Coverage**: Bao gồm các field cốt lõi từ nhiều nguồn
2. **Backward Compatibility**: Map trọn vẹn từ nguồn về VMS Schema
3. **Normalization**: Chuẩn hóa cấu trúc và naming
4. **Deduplication**: Loại bỏ duplicates và hợp nhất thông tin
5. **Extensibility**: Hỗ trợ record format, API wrapper và mở rộng nguồn

### Next Steps
1. Hoàn thiện/đồng bộ `schemas/unified.schema.json` theo chiến lược trên (nếu cần)
2. Hoàn thiện adapters CVE.org, NVD; bổ sung KEV, Vendor KB
3. Thiết lập validation suite với samples đa nguồn (`docs/samples/...`)
4. Bổ sung usage examples/API, và chính sách merge mặc định theo môi trường
5. Xây dựng tiện ích migration/transform để tái lập dữ liệu khi thay đổi schema
