# NVD Schema Analysis

## Tổng quan

Schema NVD (National Vulnerability Database) là JSON Schema định nghĩa cấu trúc dữ liệu cho NVD Vulnerability Data API. Schema này được thiết kế để trả về dữ liệu CVE từ NVD thông qua API, với hỗ trợ pagination và các metrics được NVD evaluate.

**Schema Information:**
- **$schema**: `http://json-schema.org/draft-07/schema#`
- **Title**: JSON Schema for NVD Vulnerability Data API version 2.2.3
- **Type**: API Response Schema với pagination support

## Cấu trúc Root Level

Schema NVD là một API response schema, khác với cve.org schema (record format). Nó bao gồm:

### Required Fields
- `resultsPerPage`: Số kết quả trên mỗi trang
- `startIndex`: Chỉ số bắt đầu của kết quả
- `totalResults`: Tổng số kết quả
- `format`: Format của response
- `version`: Phiên bản API
- `timestamp`: Timestamp của response
- `vulnerabilities`: Mảng chứa các CVE items

## Root Level Fields

### resultsPerPage
- **Type**: `integer`
- **Description**: Số lượng kết quả trên mỗi trang trong API response
- **Required**: Yes

### startIndex
- **Type**: `integer`
- **Description**: Chỉ số bắt đầu của kết quả trong pagination
- **Required**: Yes

### totalResults
- **Type**: `integer`
- **Description**: Tổng số kết quả có sẵn
- **Required**: Yes

### format
- **Type**: `string`
- **Description**: Format của API response
- **Required**: Yes

### version
- **Type**: `string`
- **Description**: Phiên bản của NVD API
- **Required**: Yes

### timestamp
- **Type**: `string`
- **Format**: `date-time`
- **Description**: Timestamp khi API response được tạo
- **Required**: Yes

### vulnerabilities
- **Type**: `array`
- **Items**: `def_cve_item`
- **Description**: NVD feed array of CVE
- **Required**: Yes

## CVE Item Structure

### def_cve_item
Wrapper object cho CVE item trong API response.

#### Required Fields
- `cve`: CVE item object

#### Properties
- `cve`: Reference to `cve_item` definition

### cve_item
Object chứa thông tin chi tiết về một CVE.

#### Required Fields
- `id`: CVE identifier
- `published`: Ngày/giờ CVE được publish
- `lastModified`: Ngày/giờ CVE được modify lần cuối
- `references`: Mảng các references
- `descriptions`: Mảng các descriptions

#### Optional Fields
- `sourceIdentifier`: Identifier của nguồn
- `vulnStatus`: Trạng thái vulnerability
- `evaluatorComment`: Comment từ NVD evaluator
- `evaluatorSolution`: Solution từ NVD evaluator
- `evaluatorImpact`: Impact assessment từ NVD evaluator
- `cisaExploitAdd`: CISA exploit addition date
- `cisaActionDue`: CISA action due date
- `cisaRequiredAction`: CISA required action
- `cisaVulnerabilityName`: CISA vulnerability name
- `cveTags`: Mảng các CVE tags
- `metrics`: Metrics object chứa CVSS scores
- `weaknesses`: Mảng các weaknesses (CWE)
- `configurations`: Mảng các configurations
- `vendorComments`: Mảng các vendor comments

## CVE Item Fields Detail

### id
- **Type**: `cve_id` (string)
- **Pattern**: `^CVE-[0-9]{4}-[0-9]{4,}$`
- **Description**: CVE identifier
- **Required**: Yes
- **Note**: Pattern khác với cve.org (không có giới hạn 19 digits ở cuối)

### sourceIdentifier
- **Type**: `string`
- **Description**: Identifier của nguồn cung cấp thông tin CVE
- **Required**: No

### vulnStatus
- **Type**: `string`
- **Description**: Trạng thái vulnerability (ví dụ: "Analyzed", "Awaiting Analysis")
- **Required**: No

### published
- **Type**: `string`
- **Format**: `date-time`
- **Description**: Ngày/giờ CVE được publish lần đầu
- **Required**: Yes

### lastModified
- **Type**: `string`
- **Format**: `date-time`
- **Description**: Ngày/giờ CVE được modify lần cuối
- **Required**: Yes

### evaluatorComment
- **Type**: `string`
- **Description**: Comment từ NVD evaluator về vulnerability
- **Required**: No
- **Note**: Field đặc biệt của NVD, không có trong cve.org schema

### evaluatorSolution
- **Type**: `string`
- **Description**: Solution được đề xuất bởi NVD evaluator
- **Required**: No
- **Note**: Field đặc biệt của NVD, không có trong cve.org schema

### evaluatorImpact
- **Type**: `string`
- **Description**: Đánh giá impact từ NVD evaluator
- **Required**: No
- **Note**: Field đặc biệt của NVD, không có trong cve.org schema

### CISA Fields

#### cisaExploitAdd
- **Type**: `string`
- **Format**: `date`
- **Description**: Ngày CISA thêm exploit information
- **Required**: No
- **Note**: Field đặc biệt của NVD cho CISA (Cybersecurity and Infrastructure Security Agency)

#### cisaActionDue
- **Type**: `string`
- **Format**: `date`
- **Description**: Ngày hạn cho CISA required action
- **Required**: No

#### cisaRequiredAction
- **Type**: `string`
- **Description**: Action được yêu cầu bởi CISA
- **Required**: No

#### cisaVulnerabilityName
- **Type**: `string`
- **Description**: Tên vulnerability theo CISA
- **Required**: No

### cveTags
- **Type**: `array`
- **Items**: Tag object
- **Description**: Tags mô tả CVE record với source attribution

#### Tag Object
- **Properties**:
  - `sourceIdentifier`: Email address hoặc UUID của source đóng góp thông tin
  - `tags`: Mảng các tag strings
    - **Enum Values**: `unsupported-when-assigned`, `exclusively-hosted-service`, `disputed`
- **Note**: Khác với cve.org, NVD tags có source attribution

## Descriptions

### descriptions
- **Type**: `array`
- **MinItems**: 1
- **Items**: `lang_string`
- **Description**: Mảng các mô tả đa ngôn ngữ về vulnerability
- **Required**: Yes

### lang_string
- **Type**: `object`
- **Required Fields**: `lang`, `value`
- **Properties**:
  - `lang`: Language code (string, không có pattern constraint như cve.org)
  - `value`: Text description (string, maxLength: 4096)
- **Note**: Đơn giản hơn cve.org (không có supportingMedia)

## References

### references
- **Type**: `array`
- **Items**: `reference`
- **Description**: Mảng các references
- **Required**: Yes

### reference
- **Type**: `object`
- **Required Fields**: `url`
- **Properties**:
  - `url`: URI reference (string, format: uri, minLength: 1, maxLength: 2048)
  - `source`: Source của reference (string, optional)
  - `tags`: Mảng các tag strings (array of strings, optional)
- **Note**: 
  - Không có `name` field như cve.org
  - Tags là simple strings, không có enum constraints như cve.org
  - Có `source` field để track nguồn reference

## Metrics

### metrics
- **Type**: `object`
- **Description**: Metric scores cho vulnerability như được tìm thấy trên NVD
- **Properties**:
  - `cvssMetricV40`: CVSS V4.0 scores (array)
  - `cvssMetricV31`: CVSS V3.1 scores (array)
  - `cvssMetricV30`: CVSS V3.0 scores (array)
  - `cvssMetricV2`: CVSS V2.0 scores (array)
- **Note**: Tất cả các CVSS metrics là arrays, cho phép multiple scores từ different sources

### CVSS Metric Structure

Tất cả CVSS metrics có cấu trúc tương tự với các fields sau:

#### Common Fields (all CVSS versions)
- `source`: Source của CVSS score (string, required)
- `type`: Type of metric (enum: `"Primary"` hoặc `"Secondary"`, required)
- `cvssData`: CVSS data object (reference to external CVSS schema, required)

#### CVSS v2.0 Specific Fields
- `baseSeverity`: Base severity string (string, optional)
- `exploitabilityScore`: Exploitability subscore (number, 0-10, optional)
- `impactScore`: Impact subscore (number, 0-10, optional)
- `acInsufInfo`: AC Insufficient Info flag (boolean, optional)
- `obtainAllPrivilege`: Obtain All Privilege flag (boolean, optional)
- `obtainUserPrivilege`: Obtain User Privilege flag (boolean, optional)
- `obtainOtherPrivilege`: Obtain Other Privilege flag (boolean, optional)
- `userInteractionRequired`: User Interaction Required flag (boolean, optional)

#### CVSS v3.0 and v3.1 Fields
- `exploitabilityScore`: Exploitability subscore (number, 0-10, optional)
- `impactScore`: Impact subscore (number, 0-10, optional)

#### CVSS v4.0 Fields
- Chỉ có common fields (source, type, cvssData)

### CVSS Data References

CVSS data được reference từ external schemas:
- **CVSS v2.0**: `https://csrc.nist.gov/schema/nvd/api/2.0/external/cvss-v2.0.json`
- **CVSS v3.0**: `https://csrc.nist.gov/schema/nvd/api/2.0/external/cvss-v3.0.json`
- **CVSS v3.1**: `https://csrc.nist.gov/schema/nvd/api/2.0/external/cvss-v3.1.json`
- **CVSS v4.0**: `https://csrc.nist.gov/schema/nvd/api/2.0/external/cvss-v4.0.json`

### def_subscore
- **Type**: `number`
- **Minimum**: 0
- **Maximum**: 10
- **Description**: CVSS subscore (exploitability hoặc impact)

## Weaknesses

### weaknesses
- **Type**: `array`
- **Items**: `weakness`
- **Description**: Mảng các weaknesses (thường là CWE - Common Weakness Enumeration)
- **Required**: No
- **Note**: Field này tương đương với `problemTypes` trong cve.org nhưng có cấu trúc khác

### weakness
- **Type**: `object`
- **Required Fields**: `source`, `type`, `description`
- **Properties**:
  - `source`: Source của weakness information (string)
  - `type`: Type của weakness, thường là CWE ID (string, ví dụ: "CWE-79")
  - `description`: Mảng các mô tả đa ngôn ngữ (array of lang_string, minItems: 0)
- **Note**: 
  - Không có pattern validation cho CWE ID như cve.org
  - Có thể có nhiều descriptions cho cùng một weakness

## Configurations

### configurations
- **Type**: `array`
- **Items**: `config`
- **Description**: Mảng các configurations (CPE applicability statements)
- **Required**: No
- **Note**: Tương đương với `cpeApplicability` trong cve.org

### config
- **Type**: `object`
- **Required Fields**: `nodes`
- **Properties**:
  - `operator`: Logical operator (enum: `"AND"` hoặc `"OR"`, optional)
  - `negate`: Negate flag (boolean, optional)
  - `nodes`: Mảng các configuration nodes (array of node, required)

### node
- **Type**: `object`
- **Description**: Defines a configuration node in an NVD applicability statement
- **Required Fields**: `operator`, `cpeMatch`
- **Properties**:
  - `operator`: Logical operator (enum: `"AND"` hoặc `"OR"`)
  - `negate`: Negate flag (boolean, optional)
  - `cpeMatch`: Mảng các CPE match objects (array of cpe_match)

### cpe_match
- **Type**: `object`
- **Description**: CPE match string hoặc range
- **Required Fields**: `vulnerable`, `criteria`, `matchCriteriaId`
- **Properties**:
  - `vulnerable`: Boolean flag indicating if CPE is vulnerable
  - `criteria`: CPE criteria string (string, không có pattern validation như cve.org)
  - `matchCriteriaId`: UUID của match criteria (string, format: uuid)
  - `versionStartExcluding`: Version start (excluding) (string, optional)
  - `versionStartIncluding`: Version start (including) (string, optional)
  - `versionEndExcluding`: Version end (excluding) (string, optional)
  - `versionEndIncluding`: Version end (including) (string, optional)
- **Note**: 
  - Khác với cve.org: có `matchCriteriaId` là required
  - Không có pattern validation cho CPE criteria
  - Version fields là simple strings, không có version type như cve.org

## Vendor Comments

### vendorComments
- **Type**: `array`
- **Items**: `vendorComment`
- **Description**: Mảng các comments từ vendors
- **Required**: No
- **Note**: Field đặc biệt của NVD, không có trong cve.org schema

### vendorComment
- **Type**: `object`
- **Required Fields**: `organization`, `comment`, `lastModified`
- **Properties**:
  - `organization`: Tên organization của vendor (string)
  - `comment`: Comment text từ vendor (string)
  - `lastModified`: Ngày/giờ comment được modify (string, format: date-time)
- **Note**: Cho phép vendors cung cấp comments về vulnerability

## Core Definitions

### cve_id
- **Type**: `string`
- **Pattern**: `^CVE-[0-9]{4}-[0-9]{4,}$`
- **Description**: CVE identifier format
- **Note**: Pattern đơn giản hơn cve.org (không có giới hạn 19 digits)

### lang_string
- **Type**: `object`
- **Required Fields**: `lang`, `value`
- **Properties**:
  - `lang`: Language code (string, không có pattern validation)
  - `value`: Text value (string, maxLength: 4096)
- **Note**: Đơn giản hơn cve.org (không có BCP 47 pattern, không có supportingMedia)

### reference
- **Type**: `object`
- **Required Fields**: `url`
- **Properties**:
  - `url`: URI (string, format: uri, minLength: 1, maxLength: 2048)
  - `source`: Source identifier (string, optional)
  - `tags`: Array of tag strings (array of strings, optional)
- **Note**: 
  - Không có `name` field
  - Tags không có enum constraints
  - Có `source` field

### weakness
- **Type**: `object`
- **Required Fields**: `source`, `type`, `description`
- **Properties**: Xem chi tiết trong phần [Weaknesses](#weaknesses)

### config
- **Type**: `object`
- **Required Fields**: `nodes`
- **Properties**: Xem chi tiết trong phần [Configurations](#configurations)

### node
- **Type**: `object`
- **Required Fields**: `operator`, `cpeMatch`
- **Properties**: Xem chi tiết trong phần [Configurations](#configurations)

### cpe_match
- **Type**: `object`
- **Required Fields**: `vulnerable`, `criteria`, `matchCriteriaId`
- **Properties**: Xem chi tiết trong phần [Configurations](#configurations)

### vendorComment
- **Type**: `object`
- **Required Fields**: `organization`, `comment`, `lastModified`
- **Properties**: Xem chi tiết trong phần [Vendor Comments](#vendor-comments)

### CVSS Metric Definitions

#### cvss-v2
- **Required Fields**: `source`, `type`, `cvssData`
- **Properties**: Xem chi tiết trong phần [CVSS Metric Structure](#cvss-metric-structure)

#### cvss-v30
- **Required Fields**: `source`, `type`, `cvssData`
- **Properties**: Xem chi tiết trong phần [CVSS Metric Structure](#cvss-metric-structure)

#### cvss-v31
- **Required Fields**: `source`, `type`, `cvssData`
- **Properties**: Xem chi tiết trong phần [CVSS Metric Structure](#cvss-metric-structure)

#### cvss-v40
- **Required Fields**: `source`, `type`, `cvssData`
- **Properties**: Xem chi tiết trong phần [CVSS Metric Structure](#cvss-metric-structure)

#### def_subscore
- **Type**: `number`
- **Minimum**: 0
- **Maximum**: 10
- **Description**: CVSS subscore

## Field Summary by Category

### API Response Fields
- `resultsPerPage`, `startIndex`, `totalResults`, `format`, `version`, `timestamp`, `vulnerabilities`

### CVE Identification
- `id` (CVE ID)
- `sourceIdentifier`
- `vulnStatus`

### Timestamps
- `published` (required)
- `lastModified` (required)

### Vulnerability Description
- `descriptions` (array, required, multilingual)

### References
- `references` (array, required)
- Reference objects với `url`, `source`, `tags`

### Metrics & Scoring
- `metrics` (object với cvssMetricV40, cvssMetricV31, cvssMetricV30, cvssMetricV2)
- Multiple CVSS scores từ different sources
- Primary và Secondary metrics

### Problem Classification
- `weaknesses` (array, CWE information)

### Affected Products
- `configurations` (array, CPE applicability statements)

### NVD-Specific Fields
- `evaluatorComment`, `evaluatorSolution`, `evaluatorImpact`
- `cisaExploitAdd`, `cisaActionDue`, `cisaRequiredAction`, `cisaVulnerabilityName`
- `vendorComments`
- `cveTags` (với source attribution)

## Constraints & Validation Rules

### Required Field Rules
1. **Root Level**: `resultsPerPage`, `startIndex`, `totalResults`, `format`, `version`, `timestamp`, `vulnerabilities`
2. **CVE Item**: `id`, `published`, `lastModified`, `references`, `descriptions`
3. **Reference**: `url`
4. **Weakness**: `source`, `type`, `description`
5. **Config**: `nodes`
6. **Node**: `operator`, `cpeMatch`
7. **CPE Match**: `vulnerable`, `criteria`, `matchCriteriaId`
8. **Vendor Comment**: `organization`, `comment`, `lastModified`
9. **CVSS Metrics**: `source`, `type`, `cvssData`

### Array Constraints
- `descriptions`: MinItems: 1
- `weaknesses.description`: MinItems: 0 (có thể empty)

### String Length Constraints
- `lang_string.value`: MaxLength: 4096
- `reference.url`: MinLength: 1, MaxLength: 2048

### Pattern Constraints
- CVE ID: `^CVE-[0-9]{4}-[0-9]{4,}$` (không có giới hạn 19 digits)
- UUID (matchCriteriaId): format: uuid

### Enum Constraints
- CVSS Metric Type: `"Primary"`, `"Secondary"`
- Config/Node Operator: `"AND"`, `"OR"`
- CVE Tags: `"unsupported-when-assigned"`, `"exclusively-hosted-service"`, `"disputed"`

### Number Constraints
- `def_subscore`: Minimum: 0, Maximum: 10

## Differences from cve.org Schema

### Structural Differences
1. **API Response Format**: NVD là API response schema với pagination, cve.org là record format
2. **Container Structure**: NVD không có container structure (CNA/ADP) như cve.org
3. **Flat Structure**: NVD có cấu trúc phẳng hơn, không có nested containers

### Field Differences

#### Fields Only in NVD
- `evaluatorComment`, `evaluatorSolution`, `evaluatorImpact`
- `cisaExploitAdd`, `cisaActionDue`, `cisaRequiredAction`, `cisaVulnerabilityName`
- `vendorComments`
- `sourceIdentifier`, `vulnStatus`
- API pagination fields

#### Fields Only in cve.org
- `dataType`, `dataVersion`
- `cveMetadata` (với assignerOrgId, state, serial, dates)
- `containers` (CNA/ADP structure)
- `providerMetadata`
- `title`, `dateAssigned`, `datePublic`
- `affected` (product information với version ranges)
- `problemTypes` (với CWE pattern validation)
- `impacts`, `configurations` (descriptions), `workarounds`, `solutions`, `exploits`
- `timeline`, `credits`, `source`, `taxonomyMappings`
- `cpeApplicability` (cấu trúc khác với NVD configurations)

#### Field Variations
1. **CVE ID Pattern**: 
   - NVD: `^CVE-[0-9]{4}-[0-9]{4,}$`
   - cve.org: `^CVE-[0-9]{4}-[0-9]{4,19}$`

2. **Descriptions**:
   - NVD: Simple lang_string (lang, value)
   - cve.org: Complex với supportingMedia

3. **References**:
   - NVD: url, source, tags (simple strings)
   - cve.org: url, name, tags (với enum constraints)

4. **Weaknesses vs ProblemTypes**:
   - NVD: weaknesses (source, type, description)
   - cve.org: problemTypes (descriptions với CWE ID pattern)

5. **Configurations**:
   - NVD: configurations (CPE applicability với matchCriteriaId)
   - cve.org: cpeApplicability (tương tự nhưng không có matchCriteriaId requirement)

6. **Metrics**:
   - NVD: metrics object với arrays cho mỗi CVSS version, có source và type
   - cve.org: metrics array với scenarios, không có source/type separation

7. **Tags**:
   - NVD: cveTags với source attribution
   - cve.org: tags trong containers (CNA/ADP) với enum constraints

### Data Model Differences
1. **Source Attribution**: NVD có source attribution cho nhiều fields (tags, weaknesses, metrics)
2. **Multiple Scores**: NVD hỗ trợ multiple CVSS scores từ different sources với Primary/Secondary classification
3. **Product Information**: 
   - NVD: Chỉ có CPE-based configurations
   - cve.org: Có cả product information (vendor/product, packageName) và CPE
4. **Rich Metadata**: cve.org có nhiều metadata hơn (timeline, credits, taxonomy mappings)

## Notes & Best Practices

1. **API Usage**: Schema này được thiết kế cho API responses, không phải để submit CVE records
2. **Pagination**: Sử dụng `resultsPerPage`, `startIndex`, `totalResults` để paginate through results
3. **Multiple Sources**: NVD có thể có multiple CVSS scores từ different sources, sử dụng `type` field để phân biệt Primary/Secondary
4. **Source Attribution**: Nhiều fields có source information để track nguồn dữ liệu
5. **External CVSS Schemas**: CVSS data được reference từ external schemas, cần resolve các references này
6. **CISA Fields**: NVD có các fields đặc biệt cho CISA (Cybersecurity and Infrastructure Security Agency)
7. **Vendor Comments**: NVD cho phép vendors cung cấp comments về vulnerabilities
8. **Weaknesses**: NVD sử dụng weaknesses array thay vì problemTypes như cve.org
9. **Configurations**: NVD configurations yêu cầu matchCriteriaId, khác với cve.org
10. **No Container Structure**: NVD không có container structure, tất cả fields ở cùng level

## API Response Example Structure

```json
{
  "resultsPerPage": 20,
  "startIndex": 0,
  "totalResults": 100,
  "format": "JSON",
  "version": "2.2.3",
  "timestamp": "2024-01-01T00:00:00Z",
  "vulnerabilities": [
    {
      "cve": {
        "id": "CVE-2024-0001",
        "sourceIdentifier": "cve@mitre.org",
        "vulnStatus": "Analyzed",
        "published": "2024-01-01T00:00:00Z",
        "lastModified": "2024-01-02T00:00:00Z",
        "descriptions": [...],
        "references": [...],
        "metrics": {...},
        "weaknesses": [...],
        "configurations": [...]
      }
    }
  ]
}
```

