# CVE.org Schema Analysis

## Tổng quan

Schema CVE từ cve.org (CVE Record Format) là một JSON Schema phức tạp định nghĩa cấu trúc dữ liệu cho CVE Records. Schema này hỗ trợ việc mô tả chi tiết các lỗ hổng bảo mật với nhiều trường dữ liệu phong phú, được submit bởi các CVE Numbering Authorities (CNAs) và Authorized Data Publishers (ADPs).

**Schema Information:**
- **$schema**: `http://json-schema.org/draft-07/schema#`
- **$id**: `https://cveproject.github.io/cve-schema/schema/CVE_Record_Format.json`
- **Title**: CVE JSON record format
- **Data Version Pattern**: `^5\.(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))?$`
- **Default Data Version**: `5.2.0`

## Cấu trúc Root Level

Schema sử dụng `oneOf` để định nghĩa hai trạng thái chính của CVE Record:

### 1. Published Record
- **State**: PUBLISHED
- **Required Fields**: `dataType`, `dataVersion`, `cveMetadata`, `containers`

### 2. Rejected Record
- **State**: REJECTED
- **Required Fields**: `dataType`, `dataVersion`, `cveMetadata`, `containers`

## Root Level Fields

### dataType
- **Type**: `string`
- **Enum**: `["CVE_RECORD"]`
- **Description**: Loại thông tin được biểu diễn trong JSON instance
- **Required**: Yes

### dataVersion
- **Type**: `string`
- **Pattern**: `^5\.(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))?$`
- **Default**: `5.2.0`
- **Description**: Phiên bản của CVE schema được sử dụng để validate record này
- **Required**: Yes

### cveMetadata
- **Type**: `object`
- **Description**: Metadata về CVE ID, người yêu cầu, người assign, ngày yêu cầu, trạng thái hiện tại
- **Required**: Yes
- **Properties**: Xem chi tiết trong phần [CVE Metadata](#cve-metadata)

### containers
- **Type**: `object`
- **Description**: Các cấu trúc (containers) lưu trữ thông tin lỗ hổng liên quan đến CVE ID cụ thể
- **Required**: Yes
- **Properties**:
  - `cna`: CNA container (required, single)
  - `adp`: ADP containers (optional, array)

## CVE Metadata

### cveMetadataPublished (Published Records)

#### Required Fields
- `cveId`: CVE identifier
- `assignerOrgId`: UUID của organization assign CVE ID
- `state`: Trạng thái (phải là "PUBLISHED")

#### Optional Fields
- `assignerShortName`: Tên ngắn của organization assign
- `requesterUserId`: UUID của user yêu cầu CVE identifier
- `dateUpdated`: Ngày/giờ record được cập nhật lần cuối
- `serial`: Số serial (integer, minimum 1)
- `dateReserved`: Ngày/giờ CVE ID được reserve
- `datePublished`: Ngày/giờ CVE Record được publish lần đầu

### cveMetadataRejected (Rejected Records)

#### Required Fields
- `cveId`: CVE identifier
- `assignerOrgId`: UUID của organization assign CVE ID
- `state`: Trạng thái (phải là "REJECTED")

#### Optional Fields
- `assignerShortName`: Tên ngắn của organization assign
- `serial`: Số serial (integer, minimum 1)
- `dateUpdated`: Ngày/giờ record được cập nhật lần cuối
- `datePublished`: Ngày/giờ CVE Record được publish
- `dateRejected`: Ngày/giờ CVE ID bị reject
- `dateReserved`: Ngày/giờ CVE ID được reserve

## Container Structures

### CNA Container (cnaPublishedContainer)

Container chứa thông tin lỗ hổng được cung cấp bởi CVE Numbering Authority (CNA). Chỉ có một CNA container cho mỗi CVE record.

#### Required Fields
- `providerMetadata`: Metadata của provider
- `descriptions`: Mô tả lỗ hổng (array)
- `affected`: Danh sách sản phẩm bị ảnh hưởng (array)
- `references`: Tham chiếu (array)

#### Optional Fields
- `dateAssigned`: Ngày/giờ CVE ID được associate với vulnerability
- `datePublic`: Ngày/giờ vulnerability được công khai
- `title`: Tiêu đề, headline, hoặc cụm từ tóm tắt CVE record
- `cpeApplicability`: CPE applicability data (array)
- `problemTypes`: Thông tin loại vấn đề (CWE, OWASP, etc.)
- `impacts`: Collection of impacts
- `metrics`: Collection of impact scores (CVSS v2.0, v3.0, v3.1, v4.0)
- `configurations`: Configurations required for exploiting
- `workarounds`: Workarounds and mitigations
- `solutions`: Information about solutions or remediations
- `exploits`: Information about exploits
- `timeline`: Timeline information for significant events
- `credits`: Statements acknowledging people, organizations, or tools
- `source`: Source information
- `tags`: Tags provided by CNA
- `taxonomyMappings`: List of taxonomy items related to vulnerability

### ADP Container (adpContainer)

Container chứa thông tin lỗ hổng được cung cấp bởi Authorized Data Publisher (ADP). Có thể có nhiều ADP containers cho mỗi CVE record.

#### Required Fields
- `providerMetadata`: Metadata của provider

#### Optional Fields
- Tất cả các fields giống CNA container, ngoại trừ không có requirements về `descriptions`, `affected`, `references`

### Provider Metadata

Metadata về container provider (CNA hoặc ADP).

#### Required Fields
- `orgId`: Organizational UUID của provider

#### Optional Fields
- `shortName`: Organizational short name
- `dateUpdated`: Timestamp được set bởi system of record

## Core Definitions

### Basic Types

#### uriType
- **Type**: `string`
- **Format**: `uri` (RFC 3986)
- **MinLength**: 1
- **MaxLength**: 2048
- **Description**: Universal resource identifier

#### uuidType
- **Type**: `string`
- **Pattern**: `^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-4[0-9A-Fa-f]{3}-[89ABab][0-9A-Fa-f]{3}-[0-9A-Fa-f]{12}$`
- **Description**: Version 4 (random) UUID (RFC 4122)

#### cveId
- **Type**: `string`
- **Pattern**: `^CVE-[0-9]{4}-[0-9]{4,19}$`
- **Description**: CVE identifier format

#### timestamp
- **Type**: `string`
- **Pattern**: `^(((2000|2400|2800|(19|2[0-9](0[48]|[2468][048]|[13579][26])))-02-29)|...`
- **Description**: Date/time format based on RFC3339 và ISO8601 với optional timezone
- **Format**: `yyyy-MM-ddTHH:mm:ss[+-]ZH:ZM`

#### datestamp
- **Type**: `string`
- **Format**: `date`
- **Pattern**: Date pattern (YYYY-MM-DD)
- **Description**: Date format based on RFC3339 và ISO8601

#### version
- **Type**: `string`
- **MinLength**: 1
- **MaxLength**: 1024
- **Description**: Single version của product

#### status
- **Type**: `string`
- **Enum**: `["affected", "unaffected", "unknown"]`
- **Description**: Vulnerability status của version hoặc range of versions

#### shortName
- **Type**: `string`
- **MinLength**: 2
- **MaxLength**: 32
- **Description**: 2-32 character name để complement organization's UUID

#### orgId
- **Type**: `uuidType`
- **Description**: UUID cho organization tham gia CVE program

#### userId
- **Type**: `uuidType`
- **Description**: UUID cho user tham gia CVE program

#### language
- **Type**: `string`
- **Pattern**: `^[A-Za-z]{2,4}([_-][A-Za-z]{4})?([_-]([A-Za-z]{2}|[0-9]{3}))?$`
- **Default**: `"en"`
- **Description**: BCP 47 language code

#### englishLanguage
- **Type**: `string`
- **Pattern**: `^en([_-][A-Za-z]{4})?([_-]([A-Za-z]{2}|[0-9]{3}))?$`
- **Description**: BCP 47 language code, required to be English

### CPE Types

#### cpe22and23
- **Type**: `string`
- **Pattern**: Complex CPE 2.2/2.3 format pattern
- **MinLength**: 1
- **MaxLength**: 2048
- **Description**: Common Platform Enumeration Name in either 2.2 or 2.3 format

#### cpe23
- **Type**: `string`
- **Pattern**: CPE 2.3 format pattern
- **MinLength**: 1
- **MaxLength**: 2048
- **Description**: Common Platform Enumeration Name in 2.3 format

## Reference

### reference
- **Type**: `object`
- **Required Fields**: `url`
- **Optional Fields**: `name`, `tags`
- **Properties**:
  - `url`: URI reference (uriType)
  - `name`: User created name for reference (string, 1-512 chars)
  - `tags`: Array of tags describing the resource
    - Enum values: `broken-link`, `customer-entitlement`, `exploit`, `government-resource`, `issue-tracking`, `mailing-list`, `mitigation`, `not-applicable`, `patch`, `permissions-required`, `media-coverage`, `product`, `related`, `release-notes`, `signature`, `technical-description`, `third-party-advisory`, `vendor-advisory`, `vdb-entry`
    - Or custom tags matching pattern: `^x_.*$` (2-128 chars)

## Product Information

### product
- **Type**: `object`
- **Description**: Thông tin về set of products và services bị ảnh hưởng bởi vulnerability

#### Required Fields (AnyOf combinations)
- Phải có một trong:
  - `vendor` + `product`, HOẶC
  - `collectionURL` + `packageName`
- Phải có một trong:
  - `versions`, HOẶC
  - `defaultStatus`

#### Properties

##### vendor
- **Type**: `string`
- **MinLength**: 1
- **MaxLength**: 512
- **Description**: Tên organization, project, community, individual, hoặc user tạo hoặc maintain product

##### product
- **Type**: `string`
- **MinLength**: 1
- **MaxLength**: 2048
- **Description**: Tên của affected product

##### collectionURL
- **Type**: `uriType`
- **Description**: URL identifying a package collection
- **Examples**: Nhiều package repositories (npm, pypi, maven, etc.)

##### packageName
- **Type**: `string`
- **MinLength**: 1
- **MaxLength**: 2048
- **Description**: Tên hoặc identifier của affected software package

##### cpes
- **Type**: `array`
- **Items**: `cpe22and23`
- **UniqueItems**: true
- **Description**: Affected products defined by CPE

##### modules
- **Type**: `array`
- **Items**: `string` (1-4096 chars)
- **UniqueItems**: true
- **Description**: Danh sách affected components, features, modules, sub-components, APIs, commands, utilities, programs, hoặc functionalities

##### programFiles
- **Type**: `array`
- **Items**: `string` (1-1024 chars)
- **UniqueItems**: true
- **Description**: Danh sách affected source code files

##### programRoutines
- **Type**: `array`
- **Items**: `object`
  - **Required**: `name` (string, 1-4096 chars)
- **UniqueItems**: true
- **Description**: Danh sách affected source code functions, methods, subroutines, hoặc procedures

##### platforms
- **Type**: `array`
- **Items**: `string` (max 1024 chars)
- **MinItems**: 1
- **UniqueItems**: true
- **Description**: Danh sách specific platforms nếu vulnerability chỉ relevant trong context của platforms này
- **Examples**: `iOS`, `Android`, `Windows`, `macOS`, `x86`, `ARM`, `64 bit`, `Docker`

##### repo
- **Type**: `uriType`
- **Description**: URL của source code repository

##### defaultStatus
- **Type**: `status`
- **Description**: Default status cho versions không được list trong versions list
- **Default**: `unknown`

##### versions
- **Type**: `array`
- **MinItems**: 1
- **UniqueItems**: true
- **Items**: Version object
- **Description**: Set of product versions hoặc version ranges liên quan đến vulnerability

###### Version Object
- **Required Fields** (oneOf):
  1. `version` + `status` (max 2 properties)
  2. `version` + `status` + `versionType` (max 3 properties)
  3. `version` + `status` + `versionType` + `lessThan`
  4. `version` + `status` + `versionType` + `lessThanOrEqual`

- **Properties**:
  - `version`: Single version hoặc version at start of range
  - `status`: Vulnerability status cho version hoặc range
  - `versionType`: Version numbering system (enum: `custom`, `git`, `maven`, `python`, `rpm`, `semver`, hoặc custom 1-128 chars)
  - `lessThan`: Non-inclusive upper limit của range
  - `lessThanOrEqual`: Inclusive upper limit của range
  - `changes`: Array of status changes during range
    - **Required**: `at` (version), `status`

##### packageURL
- **Type**: `uriType`
- **Description**: Package URL (purl), unified URL specification for identifying packages
- **Examples**: `pkg:npm/foobar`, `pkg:pypi/django`, `pkg:maven/org.apache.xmlgraphics/batik-anim`

### affected
- **Type**: `array`
- **MinItems**: 1
- **Items**: `product`
- **Description**: List of affected products

## Description

### description
- **Type**: `object`
- **Required Fields**: `lang`, `value`
- **Properties**:
  - `lang`: Language code (language type)
  - `value`: Plain text description (string, 1-4096 chars)
  - `supportingMedia`: Array of supporting media objects
    - **Properties**:
      - `type`: IANA Media type (string, 1-256 chars)
        - **Examples**: `text/markdown`, `text/html`, `image/png`, `image/svg`, `audio/mp3`
      - `base64`: Boolean (default: false)
      - `value`: Media content (string, 1-16384 chars)

### descriptions
- **Type**: `array`
- **MinItems**: 1
- **UniqueItems**: true
- **Items**: `description`
- **Contains**: Must contain at least one English language description
- **Description**: List of multi-lingual descriptions của vulnerability

## Problem Types

### problemTypes
- **Type**: `array`
- **MinItems**: 1
- **UniqueItems**: true
- **Items**: Problem type object
- **Description**: Problem type information (CWE identifier, OWASP, text)

#### Problem Type Object
- **Required Fields**: `descriptions`
- **Properties**:
  - `descriptions`: Array of problem type descriptions
    - **Required**: `lang`, `description`
    - **Optional**: `cweId`, `type`, `references`
    - **Properties**:
      - `lang`: Language code
      - `description`: Text description (1-4096 chars)
      - `cweId`: CWE ID (pattern: `^CWE-[1-9][0-9]*$`, 5-9 chars)
      - `type`: Problem type source (1-128 chars)
      - `references`: References array

## References

### references
- **Type**: `array`
- **MinItems**: 1
- **MaxItems**: 512
- **UniqueItems**: true
- **Items**: `reference`
- **Description**: Reference data dưới dạng URLs hoặc file objects

## Metrics

### metrics
- **Type**: `array`
- **MinItems**: 1
- **UniqueItems**: true
- **Items**: Metrics object
- **Description**: Collection of impact scores với attribution

#### Metrics Object
- **Required Fields** (anyOf):
  - `cvssV4_0`, HOẶC
  - `cvssV3_1`, HOẶC
  - `cvssV3_0`, HOẶC
  - `cvssV2_0`, HOẶC
  - `other`

- **Properties**:
  - `format`: Name of scoring format (1-64 chars)
  - `scenarios`: Array of scenario descriptions
    - **Properties**: `lang`, `value` (default: "GENERAL", 1-4096 chars)
  - `cvssV4_0`: CVSS Version 4.0 object
  - `cvssV3_1`: CVSS Version 3.1 object
  - `cvssV3_0`: CVSS Version 3.0 object
  - `cvssV2_0`: CVSS Version 2.0 object
  - `other`: Non-standard impact description object
    - **Required**: `type`, `content`
    - **Properties**:
      - `type`: Name of non-standard format (1-128 chars)
      - `content`: JSON object (min 1 property)

### CVSS v4.0
- **Required Fields**: `version`, `vectorString`, `baseScore`, `baseSeverity`
- **Version**: `"4.0"`
- **Vector String Pattern**: Complex CVSS:4.0 pattern
- **Properties**: Nhiều metrics như `attackVector`, `attackComplexity`, `attackRequirements`, `privilegesRequired`, `userInteraction`, impact metrics, threat metrics, environmental metrics, etc.

### CVSS v3.1
- **Required Fields**: `version`, `vectorString`, `baseScore`, `baseSeverity`
- **Version**: `"3.1"`
- **Vector String Pattern**: Complex CVSS:3.1 pattern
- **Properties**: Similar to v4.0 nhưng với structure khác (includes `scope`, temporal metrics)

### CVSS v3.0
- **Required Fields**: `version`, `vectorString`, `baseScore`, `baseSeverity`
- **Version**: `"3.0"`
- **Vector String Pattern**: Complex CVSS:3.0 pattern (includes `PR:U` option)
- **Properties**: Similar to v3.1

### CVSS v2.0
- **Required Fields**: `version`, `vectorString`, `baseScore`
- **Version**: `"2.0"`
- **Vector String Pattern**: CVSS v2.0 pattern
- **Properties**: `accessVector`, `accessComplexity`, `authentication`, impact metrics, temporal metrics, environmental metrics

## CPE Applicability

### cpeApplicability
- **Type**: `array`
- **Items**: `cpeApplicabilityElement`
- **Description**: Affected products defined using CPE Applicability Language

### cpeApplicabilityElement
- **Required Fields**: `nodes`
- **Properties**:
  - `operator`: `"AND"` hoặc `"OR"`
  - `negate`: Boolean
  - `nodes`: Array of CPE nodes

### cpe_node
- **Required Fields**: `operator`, `cpeMatch`
- **Properties**:
  - `operator`: `"AND"` hoặc `"OR"`
  - `negate`: Boolean
  - `cpeMatch`: Array of CPE match objects

### cpe_match
- **Required Fields**: `vulnerable`, `criteria`
- **Properties**:
  - `vulnerable`: Boolean
  - `criteria`: CPE 2.3 format string
  - `matchCriteriaId`: UUID
  - `versionStartExcluding`: Version string
  - `versionStartIncluding`: Version string
  - `versionEndExcluding`: Version string
  - `versionEndIncluding`: Version string

## Impacts

### impacts
- **Type**: `array`
- **MinItems**: 1
- **UniqueItems**: true
- **Items**: Impact object
- **Description**: Collection of impacts của vulnerability

#### Impact Object
- **Required Fields**: `descriptions`
- **Properties**:
  - `capecId`: CAPEC ID (pattern: `^CAPEC-[1-9][0-9]{0,4}$`, 7-11 chars)
  - `descriptions`: Descriptions array

## Configurations, Workarounds, Solutions, Exploits

### configurations
- **Type**: `array`
- **MinItems**: 1
- **UniqueItems**: true
- **Items**: `description`
- **Description**: Configurations required for exploiting vulnerability

### workarounds
- **Type**: `array`
- **MinItems**: 1
- **UniqueItems**: true
- **Items**: `description`
- **Description**: Workarounds và mitigations cho vulnerability

### solutions
- **Type**: `array`
- **MinItems**: 1
- **UniqueItems**: true
- **Items**: `description`
- **Description**: Information about solutions hoặc remediations available

### exploits
- **Type**: `array`
- **MinItems**: 1
- **UniqueItems**: true
- **Items**: `description`
- **Description**: Information about exploits của vulnerability

## Timeline

### timeline
- **Type**: `array`
- **MinItems**: 1
- **UniqueItems**: true
- **Items**: Timeline event object
- **Description**: Timeline information cho significant events về vulnerability

#### Timeline Event Object
- **Required Fields**: `time`, `lang`, `value`
- **Properties**:
  - `time`: Timestamp (timestamp type)
  - `lang`: Language code
  - `value`: Summary of event (string, 1-4096 chars)

## Credits

### credits
- **Type**: `array`
- **MinItems**: 1
- **UniqueItems**: true
- **Items**: Credit object
- **Description**: Statements acknowledging people, organizations, hoặc tools

#### Credit Object
- **Required Fields**: `lang`, `value`
- **Properties**:
  - `lang`: Language code
  - `value`: Credit text (string, 1-4096 chars)
  - `user`: UUID of user being credited
  - `type`: Type hoặc role of entity being credited
    - **Default**: `"finder"`
    - **Enum**: `finder`, `reporter`, `analyst`, `coordinator`, `remediation developer`, `remediation reviewer`, `remediation verifier`, `tool`, `sponsor`, `other`

## Source

### source
- **Type**: `object`
- **MinProperties**: 1
- **Description**: Source information (who discovered it, who researched it, etc.) và optionally chain of CNA information
- **Note**: Nếu ở root level phải chứa `CNA_chain` entry

## Taxonomy Mappings

### taxonomyMappings
- **Type**: `array`
- **MinItems**: 1
- **UniqueItems**: true
- **Items**: Taxonomy mapping object
- **Description**: List of taxonomy items related to vulnerability

#### Taxonomy Mapping Object
- **Required Fields**: `taxonomyName`, `taxonomyRelations`
- **Properties**:
  - `taxonomyName`: Name of taxonomy (1-128 chars)
    - **Examples**: `ATT&CK`, `D3FEND`, `CWE`, `CVSS`
  - `taxonomyVersion`: Version of taxonomy (1-128 chars)
  - `taxonomyRelations`: Array of taxonomy relations
    - **Required**: `taxonomyId`, `relationshipName`, `relationshipValue`
    - **Properties**:
      - `taxonomyId`: Identifier in taxonomy (1-2048 chars)
      - `relationshipName`: Description of relationship (1-128 chars)
      - `relationshipValue`: Target of relationship (1-2048 chars)

## Tags

### cnaTags
- **Type**: `array`
- **MinItems**: 1
- **UniqueItems**: true
- **Items**: Tag string hoặc tag extension
- **Description**: Tags provided by CNA describing CVE Record
- **Enum Values**: `unsupported-when-assigned`, `exclusively-hosted-service`, `disputed`
- **Custom Tags**: Pattern `^x_.*$` (2-128 chars)

### adpTags
- **Type**: `array`
- **MinItems**: 1
- **UniqueItems**: true
- **Items**: Tag string hoặc tag extension
- **Description**: Tags provided by ADP describing CVE Record
- **Enum Values**: `disputed`
- **Custom Tags**: Pattern `^x_.*$` (2-128 chars)

### tagExtension
- **Type**: `string`
- **Pattern**: `^x_.*$`
- **MinLength**: 2
- **MaxLength**: 128
- **Description**: Custom tag extension

## Rejected Container

### cnaRejectedContainer
- **Type**: `object`
- **Description**: Object containing vulnerability information for rejected CVE ID
- **Required Fields**: `providerMetadata`, `rejectedReasons`
- **Properties**:
  - `providerMetadata`: Provider metadata
  - `rejectedReasons`: Reasons for rejecting CVE Record (descriptions array)
  - `replacedBy`: Array of CVE IDs that this CVE ID was rejected in favor of (array of cveId)

## Field Summary by Category

### Identification & Metadata
- `dataType`, `dataVersion`, `cveMetadata` (cveId, assignerOrgId, state, dates, serial)

### Container Information
- `providerMetadata` (orgId, shortName, dateUpdated)
- `cna` container (single, required for published)
- `adp` containers (array, optional)

### Vulnerability Description
- `title` (1-256 chars)
- `descriptions` (array, multilingual, required)
- `dateAssigned`, `datePublic`

### Affected Products
- `affected` (array of products, required)
- `product` (vendor/product hoặc collectionURL/packageName, versions/defaultStatus)
- `cpeApplicability` (CPE applicability language)

### Problem Classification
- `problemTypes` (CWE, OWASP, text descriptions)

### Impact & Scoring
- `metrics` (CVSS v2.0, v3.0, v3.1, v4.0, or other)
- `impacts` (CAPEC IDs, descriptions)

### References & Documentation
- `references` (URLs with tags, required)
- `configurations`, `workarounds`, `solutions`, `exploits`

### Additional Information
- `timeline` (significant events)
- `credits` (acknowledgments)
- `source` (discovery/research information)
- `tags` (CNA/ADP tags)
- `taxonomyMappings` (ATT&CK, CWE, etc.)

## Constraints & Validation Rules

### Required Field Rules
1. Published records: `dataType`, `dataVersion`, `cveMetadata`, `containers.cna` với `providerMetadata`, `descriptions`, `affected`, `references`
2. Rejected records: `dataType`, `dataVersion`, `cveMetadata`, `containers.cna` với `providerMetadata`, `rejectedReasons`
3. Product: Phải có vendor/product HOẶC collectionURL/packageName; phải có versions HOẶC defaultStatus
4. Descriptions: Phải có ít nhất một English language description
5. ProblemTypes: Phải có ít nhất một entry

### Uniqueness Rules
- CVE IDs must be unique
- Arrays với `uniqueItems: true`: `descriptions`, `affected`, `references`, `problemTypes`, `metrics`, `impacts`, `configurations`, `workarounds`, `solutions`, `exploits`, `timeline`, `credits`, `taxonomyMappings`, `tags`, `adp` containers

### Array Size Constraints
- `references`: Max 512 items
- `descriptions.value`: Max 4096 chars
- `supportingMedia.value`: Max 16384 chars
- `cpeId`, `product`: Max 2048 chars
- `vendor`: Max 512 chars
- `title`: Max 256 chars

### Pattern Constraints
- CVE ID: `^CVE-[0-9]{4}-[0-9]{4,19}$`
- UUID: Version 4 UUID pattern
- Language: BCP 47 format
- CPE: Complex CPE 2.2/2.3 patterns
- CVSS Vector Strings: Version-specific patterns
- Timestamp: RFC3339/ISO8601 format

## Notes & Best Practices

1. **Container Structure**: CNA container là required và unique; ADP containers là optional và có thể có nhiều
2. **Language Support**: Descriptions hỗ trợ multilingual nhưng phải có ít nhất một English description
3. **Version Management**: Versions có thể là single version hoặc ranges với complex version type support
4. **CPE vs Product**: Có thể sử dụng CPE names hoặc product information với package collections
5. **Metrics Attribution**: Metrics có thể có scenarios để specify khi nào metric nào apply
6. **Extensibility**: Custom tags với pattern `x_*` được hỗ trợ; `other` metrics format được hỗ trợ
7. **State Management**: Records có thể là Published hoặc Rejected với different required fields

