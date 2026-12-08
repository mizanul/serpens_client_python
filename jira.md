```


italy correlation ID: 01M9BFXN9CE398K4E9PD2E1C9Q
Fetching changes with git depth set to 500...
Initialized empty Git repository in /builds/es/stss/tools/sda/stss_sda/.git/
Created fresh repository.
Checking out 17047bc8 as detached HEAD (ref is refs/merge-requests/5/head)...
Skipping Git submodules setup
Executing "step_script" stage of the job script
$ echo -e "${DOCS_MESSAGE} ${RSF_DOCS_URL}/jobs/pre"
[INFO]: Documentation for the RSF initialize pipeline job can be found at https://resilient-software-factory.gitlab-pages.devlnk.net/pipeline-templates/latest/jobs/pre
$ echo -e "${LOG_INFO} Skipping custom before_script block"
[INFO]: Skipping custom before_script block
$ # Pipeline template variable check # collapsed multi-line command
[INFO]: Validating pipeline-templates variables
00:00
[INFO]: PIPELINE_TEMPLATES_REPO_URL="gitlab.devlnk.net/resilient-software-factory/pipeline-templates" 
[INFO]: LOAD_SCRIPTS_BRANCH=master
$ # Load Scripts and Vulnerability Whitelist # collapsed multi-line command
[INFO]: Loading scripts and Vulnerability Whitelist
00:02
/builds/es/stss/tools/sda/stss_sda/ci-artifacts/pipeline_templates /builds/es/stss/tools/sda/stss_sda
On branch master
Your branch is up to date with 'origin/master'.
nothing to commit, working tree clean
[INFO]: Using pipeline-templates ref Commit SHA: 7fedd9d 7fedd9dbef756f6034863c5e3145379c9a0cad56 [grafted, HEAD -> master, tag: 5.62.1, origin/master] for load scripts
$ popd # collapsed multi-line command
/builds/es/stss/tools/sda/stss_sda
[INFO]: Loaded pipeline-templates specific vulnerability whitelist
$ echo -e "${LOG_INFO} Cleaning the RELEASE_BRANCH_REGEX variable for bash" # collapsed multi-line command
[INFO]: Cleaning the RELEASE_BRANCH_REGEX variable for bash
[INFO]: RELEASE_BRANCH_REGEX_BASH=^master
$ download_securefile() { # collapsed multi-line command
DEPRECATION WARNING: The environment variable DEBUG has been deprecated and will be removed in future releases. Use GLAB_DEBUG instead.
✓ Logged in as project_14237_bot_7aa6a2c9018e9f58ce9bca068d26e441
✓ Stored your credentials in the configuration file.
What's new in glab v1.124.0
  Run: glab whatsnew
[INFO]: npe.p12 not detected in project Secure Files... skipping npe.p12 download
$ # Pipeline Variable Check # collapsed multi-line command
[INFO]: Running variable check
00:00
[INFO]: PIPELINE_TEMPLATES_ENV_NAME=u-vc3
[INFO]: Using pipeline-templates environment config file globals/environments/u-vc3.yml
[INFO]: ARTIFACT_PROXY=https://artifactory.devlnk.net/artifactory
[INFO]: CONTAINER_PROXY=artifactory.devlnk.net
[INFO]: CI_PIPELINE_SOURCE=merge_request_event
[INFO]: CI_PROJECT_CLASSIFICATION_LABEL="UNCLASSIFIED" 
[INFO]: CUSTOM_REGISTRY="artifactory.devlnk.net/rsf" 
[WARNING]: Missing FORTIFY_TOKEN variable, disabling Fortify job
[INFO]: FORTIFY_URL="https://crcg-fort.devlnk.net/ssc" 
[WARNING]: Missing Fortify SSC_PROJECT and/or SSC_VERSION variable(s), disabling Fortify SCC upload and GitLab security report export
[INFO]: CI_DEPLOY_USER="[MASKED]" is 'Deploy-Token' name
[INFO]: RELEASE_REGISTRY="harbor.devlnk.net" 
[WARNING]: Missing SONARQUBE_TOKEN variable, disabling sonarqube job
[INFO]: SONARQUBE_URL="https://sonarqube.devlnk.net" 
[INFO]: The INTERMEDIATE_REGISTRY variable has been overridden.
[INFO]: The INTERMEDIATE_REGISTRY_USER variable has been overridden.
[INFO]: The INTERMEDIATE_REGISTRY_PASSWORD variable has been overridden.
$ if [[ "${PIPELINE_TOKEN_CHECK_DISABLED}" == "false" ]]; then # collapsed multi-line command
[INFO]: Token validation check disabled
00:04
$ # Protects Release Branch # collapsed multi-line command
[INFO]: Not on a release branch
$ # Processing expected next release version # collapsed multi-line command
[INFO]: Processing next expected release version
00:01
From https://gitlab.devlnk.net/es/stss/tools/sda/stss_sda
 * [new branch]      andrew-working      -> origin/andrew-working
 * [new branch]      demo-hotfixes       -> origin/demo-hotfixes
 * [new branch]      frontend-rename     -> origin/frontend-rename
 * [new branch]      latest-compose-test -> origin/latest-compose-test
 * [new branch]      master              -> origin/master
 * [new branch]      mizan-init-task     -> origin/mizan-init-task
 * [new branch]      pipeline_fix        -> origin/pipeline_fix
 * [new tag]         0.0.2-rc.17         -> 0.0.2-rc.17
 * [new tag]         0.0.2-rc.18         -> 0.0.2-rc.18
0.0.1
0.0.2-rc.1
0.0.2-rc.10
0.0.2-rc.12
0.0.2-rc.14
0.0.2-rc.17
0.0.2-rc.18
0.0.2-rc.3
0.0.2-rc.4
0.0.2-rc.6
0.0.2-rc.8
0.0.2-rc.9
[INFO]: Current Git Tag = 0.0.2-rc.14 : Number of commits since Tag = 39
[INFO]: Most recent commit : 17047bc updated the gitlab-ci.yml for unit-test-2
[INFO]: Creating file: ci-artifacts/pipeline.env
[INFO]: Currently working from non default branch: 
[INFO]: Current version is a release candidate. Incrementing number of commits to create the next release candidate tag
[INFO]: Adding release candidate postfix to release version: 0.0.2-rc.53
$ printf "\e[0Ksection_start:%s:topic_update[collapsed=false]\r\e[0K${LOG_INFO} Project Topic/Pipeline-utilization Check\n" "$(date +%s)"
[INFO]: Project Topic/Pipeline-utilization Check
00:00
$ ${SCRIPTS_DIR}/pre/pipeline-utilization.sh
[INFO]: Listing existing project topics:
rsf-pipeline,rsf-template-container
[INFO]: All expected project topics are present, skipping topic update
$ printf "\e[0Ksection_end:%s:topic_update\r\e[0K\n" "$(date +%s)"
Running after_script
00:01
Running after script...
$ cat ${PREPROCESS_ENV_PATH}
CURRENT_VERSION=0.0.2-rc.14
RELEASE_TYPE=releaseCandidate
RELEASE_VERSION=0.0.2-rc.53
PYTHON_RELEASE_VERSION=0.0.2-rc.53
PIPELINE_VERSIONING=false
Uploading artifacts for successful job
00:05
Uploading artifacts...
ci-artifacts/scripts: found 127 matching artifact files and directories 
WARNING: ci-artifacts/ctf: no matching files. Ensure that the artifact path is relative to the working directory (/builds/es/stss/tools/sda/stss_sda) 
ci-artifacts/pipeline.env: found 1 matching artifact files and directories 
ci-artifacts/whitelist: found 2 matching artifact files and directories 
ci-artifacts/pipeline-templates-version: found 1 matching artifact files and directories 
WARNING: ci-artifacts/securefiles/: no matching files. Ensure that the artifact path is relative to the working directory (/builds/es/stss/tools/sda/stss_sda) 
ci-artifacts/scripts/pre/: excluded 1 files        
Uploading artifacts as "archive" to coordinator... 201 Created  correlation_id=01M9BGESZR5Y9AF6WG1D7B3P61 id=9340554 status=201 token=6a_BbfPZH
Uploading artifacts...
ci-artifacts/pipeline.env: found 1 matching artifact files and directories 
Uploading artifacts as "dotenv" to coordinator... 201 Created  correlation_id=01M9BGEWSQGF36YYZBQ8CRE6H1 id=9340554 status=201 token=6a_BbfPZH
Cleaning up project directory and file based variables
00:00
Job succeeded







```





```
Running with gitlab-runner 19.4.4 (6645df77)
  on pe-gpu-runner-vcsa-west-01-instance_pe-gpu-runner-vcsa-west-01 QlreFvpOs, system ID: r_pgJAfTLr8FuQ
  UUID: 01a25640-a6fe-7101-9ad8-34ad7f662552
  feature flags: FF_PRINT_POD_EVENTS:true, FF_LOG_IMAGES_CONFIGURED_FOR_JOB:true, FF_TIMESTAMPS:false, FF_GIT_URLS_WITHOUT_TOKENS:true, FF_EXPORT_HIGH_CARDINALITY_METRICS:true
Resolving secrets
Preparing the "kubernetes" executor
00:00
Using Kubernetes namespace: pe-gpu-runner-vcsa-west-01-instance
Using Kubernetes executor with image node:20-bookworm ...
Using attach strategy to execute scripts...
Using effective pull policy of [Always] for container build
Using effective pull policy of [Always] for container helper
Using effective pull policy of [Always] for container init-permissions
Preparing environment
00:11
Using FF_USE_POD_ACTIVE_DEADLINE_SECONDS, the Pod activeDeadlineSeconds will be set to the job timeout: 1h0m0s...
Subscribing to Kubernetes Pod events...
Type     Reason      Message
Normal   Scheduled   Successfully assigned pe-gpu-runner-vcsa-west-01-instance/runner-qlrefvpos-project-14237-concurrent-0-hwg4s21w to pe-gpu-runner-vcsa-west-01
Normal   Pulling   Pulling image "artifactory.devlnk.net/rsf/gitlab/gitlab-runner/gitlab-runner-helper:19.4.4"
Normal   Pulled   Successfully pulled image "artifactory.devlnk.net/rsf/gitlab/gitlab-runner/gitlab-runner-helper:19.4.4" in 24ms (24ms including waiting). Image size: 41090340 bytes.
Normal   Created   Created container: init-permissions
Normal   Started   Started container init-permissions
Normal   Pulling   Pulling image "node:20-bookworm"
Normal   Pulled   Successfully pulled image "node:20-bookworm" in 2.678s (2.678s including waiting). Image size: 398366825 bytes.
Normal   Created   Created container: build
Normal   Started   Started container build
Normal   Pulling   Pulling image "artifactory.devlnk.net/rsf/gitlab/gitlab-runner/gitlab-runner-helper:19.4.4"
Normal   Pulled   Successfully pulled image "artifactory.devlnk.net/rsf/gitlab/gitlab-runner/gitlab-runner-helper:19.4.4" in 22ms (22ms including waiting). Image size: 41090340 bytes.
Normal   Created   Created container: helper
Normal   Started   Started container helper
Running on runner-qlrefvpos-project-14237-concurrent-0-hwg4s21w via pe-gpu-runner-vcsa-west-01-instance-gitlab-runner-7b558db8wg7sn...
Getting source from Git repository
00:02
Gitaly correlation ID: 01M9BGFNPH7FRRBEAF1YJW9E3D
Fetching changes with git depth set to 20...
Initialized empty Git repository in /builds/es/stss/tools/sda/stss_sda/.git/
Created fresh repository.
Checking out 17047bc8 as detached HEAD (ref is refs/merge-requests/5/head)...
Skipping Git submodules setup
Downloading artifacts
00:01
Downloading artifacts for initialize pipeline (9340554)...
Direct download from api.us-west-1.object.storage.devlnk.net  correlation_id=01M9BGG2EQZFVYYM9TGVYAMSB5 id=9340554 status=302 token=6a_Zyxp4j
Downloading artifacts from coordinator... ok        correlation_id=01M9BGG2EQZFVYYM9TGVYAMSB5 id=9340554 status=302 token=6a_Zyxp4j
Executing "step_script" stage of the job script
00:07
$ apt-get update
Get:1 http://deb.debian.org/debian bookworm InRelease [151 kB]
Get:2 http://deb.debian.org/debian bookworm-updates InRelease [55.4 kB]
Get:3 http://deb.debian.org/debian-security bookworm-security InRelease [34.8 kB]
Get:4 http://deb.debian.org/debian bookworm/main amd64 Packages [8790 kB]
Get:5 http://deb.debian.org/debian bookworm-updates/main amd64 Packages [6924 B]
Get:6 http://deb.debian.org/debian-security bookworm-security/main amd64 Packages [390 kB]
Fetched 9428 kB in 2s (5644 kB/s)
Reading package lists...
$ apt-get install -y ca-certificates
Reading package lists...
Building dependency tree...
Reading state information...
The following packages will be upgraded:
  ca-certificates
1 upgraded, 0 newly installed, 0 to remove and 125 not upgraded.
Need to get 161 kB of archives.
After this operation, 1024 B of additional disk space will be used.
Get:1 http://deb.debian.org/debian-security bookworm-security/main amd64 ca-certificates all 20250419~deb12u2 [161 kB]
debconf: delaying package configuration, since apt-utils is not installed
Fetched 161 kB in 0s (496 kB/s)
(Reading database ... 23258 files and directories currently installed.)
Preparing to unpack .../ca-certificates_20250419~deb12u2_all.deb ...
Unpacking ca-certificates (20250419~deb12u2) over (20230311+deb12u1) ...
Setting up ca-certificates (20250419~deb12u2) ...
Updating certificates in /etc/ssl/certs...
rehash: warning: skipping ca-certificates.crt,it does not contain exactly one certificate or CRL
21 added, 15 removed; done.
Processing triggers for ca-certificates (20250419~deb12u2) ...
Updating certificates in /etc/ssl/certs...
0 added, 0 removed; done.
Running hooks in /etc/ca-certificates/update.d...
done.
$ cp "$ARTIFACTORY_CA_CERT" /usr/local/share/ca-certificates/corporate-root-ca.crt
cp: cannot stat '': No such file or directory
Cleaning up project directory and file based variables
00:00
ERROR: Job failed: command terminated with exit code 1

```







### **Improvements and Advantages of the New&#x20;**`mat_aggregator`

I initially started with the existing `mat_aggregator`, which had a relatively rigid structure and limited configurability. Although it supported basic table creation, it was not flexible enough to handle more complex database schemas and relationships.

**Limitations of the Old&#x20;**`mat_aggregator`**:**

The old implementation followed a predefined hierarchy consisting of:

- **Top-level (Property) Table:** Stored the primary property information.
- **Root Table:** Represented the main data entity.
- **Child Tables:** Stored related or dependent data.

Although this structure allowed the application to create tables, it had several limitations:

1. The table structure was relatively rigid and difficult to customize.
2. Configuration options were limited and partially hardcoded.
3. There was no built-in mechanism to define or create primary keys (PKs).
4. It did not support configurable foreign key (FK) relationships between tables.
5. It did not support defining unique keys (UKs) through configuration.
6. Establishing relationships between tables required additional logic outside the table definition.
7. Extending the structure to support different database schemas was difficult.
8. The implementation was not sufficiently scalable for handling more complex table relationships.

### **Improvements in the New&#x20;**`mat_aggregator`

The new `mat_aggregator` has been redesigned with flexibility, configurability, and extensibility as its primary goals.

Instead of relying on multiple predefined table definitions (Property, Root, and Child), the new implementation uses **a single, unified table definition in&#x20;**`app.config`.

This configuration-driven approach allows the application to dynamically create tables and establish their database constraints and relationships based entirely on the configuration.

**Key Advantages:**

1\. **Unified Table Definition:** Uses a single, consistent table definition for all tables, eliminating the need for separate Property, Root, and Child table structures.

2\. **Configuration-Driven Architecture:** Table structures, columns, constraints, and relationships are defined in `app.config`, reducing hardcoded logic.

3\. **Dynamic Table Creation:** Automatically creates database tables based on the configured definitions.

4\. **Primary Key (PK) Support:** Supports defining and automatically creating primary keys for individual tables.

5\. **Foreign Key (FK) Support:** Allows foreign key constraints to be configured to establish relationships between tables.

6\. **Unique Key (UK) Support:** Supports defining unique constraints on individual columns or combinations of columns.

7\. **Automatic Relationship Management:** Establishes relationships between tables based on the configured foreign key definitions.

8\. **Flexible Table Relationships:** Supports different table structures and relationships without requiring changes to the underlying aggregation logic.

9\. **Reduced Hardcoding:** Moves table-specific definitions and relationship logic into configuration, making the implementation easier to maintain.

10\. **Improved Extensibility:** New tables, columns, and relationships can be introduced by updating the configuration rather than modifying the core aggregation code.

11\. **Better Maintainability:** Separates database schema definitions from application logic, making the code cleaner and easier to maintain.

12\. **Improved Reusability:** The same aggregation logic can be reused across different table structures and database schemas.

13\. **Scalability:** Provides a more flexible foundation for supporting increasingly complex database structures and relationships.

### **Overall Summary**

The new `mat_aggregator` represents a significant architectural improvement over the previous implementation. The old version relied on a predefined Property–Root–Child hierarchy and offered limited control over database schema creation. The new version introduces a unified, configuration-driven architecture that gives us greater control over table definitions, primary keys, foreign keys, unique constraints, and table relationships.

**Most importantly, the new implementation separates the database schema definition from the aggregation logic.** This makes the solution more flexible, reusable, maintainable, and extensible. We can now define and create complex relational database structures through `app.config` without having to introduce table-specific logic into the aggregator itself.


---

### **Additional Testing, Flexibility, and Future Enhancements**

I also tested the new `mat_aggregator` with other top-level tables, such as `TestCaseProperties`. When all column definitions and unique key constraints are specified in `app.config`, the aggregator successfully creates the corresponding tables and imports the data accordingly.

However, the current implementation still requires column names and unique key definitions to be explicitly specified in `app.config`. Although this is more flexible than the previous implementation, we can make it even more dynamic.

**Potential Further Enhancements:**

1\. **Dynamic Column Discovery:** We could eliminate the need to define column names in `app.config`. If a table already exists in SQLite, the aggregator could automatically discover its column names and structure directly from the SQLite database.

2\. **Dynamic Unique Key Handling:** We could extend the implementation to identify existing unique key definitions or determine the appropriate constraints dynamically, further reducing configuration requirements.

3\. **SQLite-to-PostgreSQL Migration:** The same aggregator can be extended with additional functionality to import SQLite tables and their data directly into a PostgreSQL database. This would allow us to reuse the existing aggregation logic rather than developing a separate migration mechanism.

4\. **Configurable Database Targets:** We can further extend the architecture to support multiple database targets, including MSSQL and PostgreSQL, while reusing the same table definitions and aggregation logic wherever possible.

Ultimately, **how dynamic and flexible we make the aggregator depends on our requirements.** The current implementation already provides a significant improvement, but there is room to reduce hardcoded configuration and introduce automatic schema discovery.

### **Recommendation**

My recommendation is to maintain support for both MSSQL and PostgreSQL.

- **MSSQL:** Keep it as a backup database and retain the existing functionality.
- **PostgreSQL:** Use it as an additional database target and potentially make it the primary database going forward.

This approach gives us flexibility without immediately removing the existing MSSQL implementation. We can continue supporting both databases for now and, in the future, decide whether to retain both or move entirely to PostgreSQL based on project requirements.

This would provide a gradual transition with minimal disruption while keeping our options open for future development.

Additionally, I recommend optimizing the data integration approach in PostgreSQL. Rather than importing individual tables and having CUBE perform joins across multiple tables at query time, we can create pre-joined database views in PostgreSQL that combine the required data from multiple source tables.

This approach offers several advantages:
- Simpler CUBE implementation: CUBE can query the pre-joined views directly without having to define and maintain additional join relationships.
- Improved query performance: PostgreSQL can handle the joins at the database level, reducing the complexity of queries generated by CUBE.
- Reduced development effort: We avoid duplicating join logic and relationships within the CUBE data models.
- Centralized data logic: Join conditions and relationships are maintained in PostgreSQL, making the data layer easier to manage and maintain.
- Better scalability: We can optimize the PostgreSQL views and underlying indexes as data volume and query complexity increase.
This approach gives us flexibility without immediately removing the existing MSSQL implementation. We can continue supporting both databases for now and, in the future, decide whether to retain both or move entirely to PostgreSQL based on project requirements.

Overall, this provides a gradual transition with minimal disruption while simplifying the CUBE data models, reducing development overhead, and potentially improving query performance.

One technical consideration: If the pre-joined datasets become large or query performance becomes critical, we should also evaluate PostgreSQL materialized views, which can store precomputed join results rather than executing the joins every time.


---

Yes. There are several ways to significantly improve the performance of your `mat_aggregator` when inserting data into MSSQL.

I suspect your current implementation is spending considerable time checking whether each row already exists before inserting it. If you are executing individual SQL statements for every row and relying on primary key, foreign key, and unique constraints, the overhead can become substantial.

**My recommendation is to move from row-by-row insertion to batch-based insertion, while allowing SQL Server to enforce data integrity.**

You do not need to sacrifice duplicate protection or relational integrity to improve performance.

## **1. Why the current implementation may be slow**

For example, suppose you have 100,000 records to insert into a table.

Your current implementation might be doing something like this:

```
SELECT COUNT(*)
FROM TestCaseProperties
WHERE PropertyName = @PropertyName
  AND TestRunID = @TestRunID;

-- If not exists
INSERT INTO TestCaseProperties (...)
VALUES (...);
```

This means:

- Execute a SELECT for each row.
- Check whether the row already exists.
- Execute an INSERT if it does not.
- Validate primary key and unique constraints.
- Validate foreign key constraints.

If you have multiple tables and thousands of rows per table, the number of database round trips becomes very large.

Also, SQL Server must maintain the indexes associated with primary keys and unique constraints.

## **2. Recommended performance improvements**

### **A. Use SQL Server Bulk Insert (**`SqlBulkCopy`**)**

Highest priority

Instead of inserting records individually, use the .NET `SqlBulkCopy` class.

It is designed to insert thousands or millions of records efficiently.

For example:

```
using (var bulkCopy = new SqlBulkCopy(connection))
{
    bulkCopy.DestinationTableName = "TestCaseProperties";
    bulkCopy.BatchSize = 5000;
    bulkCopy.BulkCopyTimeout = 300;

    bulkCopy.WriteToServer(dataTable);
}
```

**Advantages:**

- Inserts thousands of records in batches.
- Reduces database round trips.
- Avoids executing individual INSERT statements.
- Supports large datasets.
- Can significantly improve import performance.

One consideration: direct bulk copying into a destination table will not automatically skip duplicate records. If a unique constraint is violated, the batch can fail.

For your aggregator, I recommend using a staging-table approach.

### **B. Use staging tables and set-based insertion**

My recommended architecture

Instead of checking duplicates one record at a time, use a temporary or staging table.

The process would be:

**1. Read SQLite data**

Load records into a DataTable or equivalent structure

**2. Bulk insert into MSSQL staging table**

Use SqlBulkCopy, for example, 5,000 rows per batch

**3. Execute one set-based SQL operation**

Identify existing records and insert only new records

**4. Insert into destination table**

MSSQL enforces PK, FK and UK constraints

**5. Complete transaction and clean staging data**

For example, instead of checking each row individually:

```
INSERT INTO TestCaseProperties
(
    TestRunID,
    PropertyName,
    PropertyValue
)
SELECT
    S.TestRunID,
    S.PropertyName,
    S.PropertyValue
FROM Staging_TestCaseProperties S
WHERE NOT EXISTS
(
    SELECT 1
    FROM TestCaseProperties T
    WHERE T.TestRunID = S.TestRunID
      AND T.PropertyName = S.PropertyName
);
```

This checks for existing records using a single set-based operation rather than executing a separate SELECT for every record.

Keep the unique constraint on `(TestRunID, PropertyName)` as the final safeguard against duplicates, including concurrent imports.

### **C. Keep database constraints, but avoid unnecessary validation**

I would not recommend removing your primary keys, foreign keys, or unique constraints.

They are important for data integrity.

Instead:

| Constraint                    | Recommendation                           |
| ----------------------------- | ---------------------------------------- |
| Primary Key                   | Keep                                     |
| Foreign Key                   | Keep                                     |
| Unique Key                    | Keep                                     |
| Duplicate SELECT per row      | Eliminate                                |
| Individual INSERT per row     | Replace with batch insertion             |
| Relationship validation in C# | Minimize where SQL Server can enforce it |

SQL Server is optimized to enforce these constraints internally.

### **D. Insert tables in dependency order**

Since your aggregator supports relationships between tables, insert them in dependency order.

For example:

1. TestRun
2. TestCase
3. TestCaseProperties
4. TestRunProperties

Parent records should be inserted before child records when foreign key relationships require it.

This avoids unnecessary FK failures and retry operations.

### **E. Use transactions and configurable batch sizes**

Instead of committing every row individually, use transactions for a batch or a group of related operations.

For example:

- Batch size: 5,000 records.
- Bulk insert into staging.
- Execute set-based INSERT.
- Commit transaction.
- Continue with the next batch.

The ideal batch size depends on row width, indexes, transaction log capacity, and server resources. Benchmark 1,000, 5,000, and 10,000 rows.

## **3. What I recommend for your new&#x20;**`mat_aggregator`

I would extend your existing configuration-driven architecture rather than redesign the aggregator.

**Proposed architecture**

**SQLite Source**

Input

**Existing Aggregator**

- Read table definitions from `app.config`
- Read SQLite data
- Resolve table relationships

**New MSSQL Bulk Import Engine**

- Generate staging tables
- Execute SqlBulkCopy
- Perform set-based duplicate detection
- Insert new records

**MSSQL Destination**

- PK
- FK
- UK
- Referential integrity

I would also add a configuration option to choose the import strategy:

```
<Aggregator
    database="MSSQL"
    importMode="Bulk"
    batchSize="5000"
    duplicateHandling="Skip"
    useStagingTable="true" />
```

This is illustrative; you can adapt it to your existing `app.config` structure.

## **4. My implementation priorities**

| Priority | Enhancement                   | Expected benefit                    |
| -------- | ----------------------------- | ----------------------------------- |
| 1        | SqlBulkCopy                   | Fewer database round trips          |
| 2        | Staging tables                | Efficient bulk loading              |
| 3        | Set-based duplicate detection | Eliminate per-row SELECT            |
| 4        | Batch transactions            | Reduce transaction overhead         |
| 5        | Dependency ordering           | Avoid FK failures                   |
| 6        | Performance logging           | Identify slow tables and operations |

**One important consideration:** If the destination table is empty, you can potentially bulk-copy directly into it without duplicate checking, provided the source data is already validated. For existing tables, use staging and set-based insertion.

## **5. One question about your current implementation**

How are you currently inserting data into MSSQL?

**1. Current insertion method**

Individual INSERT statements using SqlCommand

DataTable with SqlBulkCopy

SqlDataAdapter / DataAdapter

Other / custom implementation

**2. How do you currently handle duplicates?**

SELECT before every INSERT

Attempt INSERT and catch unique constraint exceptions

Check duplicates in C# using collections

Rely on MSSQL constraints only

Combination of these approaches

Submit

Based on these answers, I can help redesign the MSSQL insertion engine while preserving your existing `app.config` definitions, PK/FK/UK generation, and table relationships.



---

```
include:
  - project: 'resilient-software-factory/pipeline-templates'
    file: 
      - 'templates/container.yml'

variables:
  # needed for closed area approvals
  RUN_CUSTOMER_SECURITY_JOBS: "true"
  RUN_SECONDARY_VALIDATION_JOBS: "true"
  RUN_RECOMMENDED_JOBS: "true"
  TESTS_DISABLED: "false"

  OSCAP_DISABLED: "false"
  CONTAINER_SCANNING_DISABLED: "false"
  STACKROX_DISABLED: "false"

  RELEASE_DISABLED: "false"
  RELEASE_BRANCH_REGEX: "/^master/"
  
  RELEASE_LATEST_TAG_DISABLED: "false"
  RELEASE_VERSION_TAG_DISABLED: "false"

  # build stages release area. Release stage copies out of here.
  # REGISTRY_PATH definition wins over INTERMEDIATE_REGISTRY_IMAGE
  # hence why it's specified in the subproject.
  INTERMEDIATE_REGISTRY: "harbor.devlnk.net"
  INTERMEDIATE_REGISTRY_USER: "${STSS_HARBOR_ROBOT_USER}"
  INTERMEDIATE_REGISTRY_PASSWORD: "${STSS_HARBOR_ROBOT_PASSWORD}"
  
  CONTEXT: "$CI_PROJECT_DIR"  
  SUB_PROJECT_PATHS: "web backend"

.sub_project_template:
  parallel:
    matrix:
      - SUB_PROJECT_PATH: "web" 
        DOCKERFILE: "Dockerfile"
        CONTEXT: "$CI_PROJECT_DIR/web"
        CONTAINER_BUILD_DISABLED: "false"
        BASE_IMAGE_TYPE: debian12-container
        # build stage release path (built images go here)
        REGISTRY_PATH: "${RELEASE_REGISTRY}/stss/staging/sda/frontend"
        # release stage release path, takes form build stages release 
        # path and copies over to this path
        RELEASE_REGISTRY_PATH: "${RELEASE_REGISTRY}/stss/sda/frontend"

      - SUB_PROJECT_PATH: "backend" 
        DOCKERFILE: "Dockerfile"
        CONTAINER_BUILD_DISABLED: "false"
        CONTEXT: "$CI_PROJECT_DIR/backend"
        BASE_IMAGE_TYPE: debian12-container
        RELEASE_REGISTRY_PATH: "${RELEASE_REGISTRY}/stss/sda/backend"
        REGISTRY_PATH: "${RELEASE_REGISTRY}/stss/staging/sda/backend"
unit_test:
  image: node:20-bookworm

  parallel:
    matrix:
      - SUB_PROJECT_PATH: "web"

  script:
    - cd "$SUB_PROJECT_PATH"
    - node --version
    - npm --version
    - npm ci --cafile "$ARTIFACTORY_CA_CERT"
    - npm test
```

```
script:
  - apt-get update
  - apt-get install -y ca-certificates
  - cp "$ARTIFACTORY_CA_CERT" /usr/local/share/ca-certificates/corporate-root-ca.crt
  - update-ca-certificates
  - cd "$SUB_PROJECT_PATH"
  - npm ci
  - npm test

```
