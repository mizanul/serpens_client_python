
```
Executing "step_script" stage of the job script
01:12
$ cd "$SUB_PROJECT_PATH"
$ node --version
v20.20.2
$ npm --version
10.8.2
$ npm ci
npm error code UNABLE_TO_VERIFY_LEAF_SIGNATURE
npm error errno UNABLE_TO_VERIFY_LEAF_SIGNATURE
npm error request to https://artifactory.devlnk.net/artifactory/api/npm/npm-remote/jest failed, reason: unable to verify the first certificate
npm error A complete log of this run can be found in: /root/.npm/_logs/2026-12-08T17_46_58_751Z-debug-0.log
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
