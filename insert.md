The important issue in your configuration is that you have **three related tables with different levels of parent-child relationships**, and the `UniqueKeys` must be interpreted differently from the primary key.

Since your source data comes from SQLite and the destination is MSSQL, I recommend implementing a metadata-driven insertion process in C# that:

1. Reads records from SQLite.
2. Inserts parent records into MSSQL first.
3. Retrieves the generated identity values.
4. Uses the parent-child join conditions to identify related records.
5. Prevents duplicate inserts using the configured unique-key combinations.

There is also an important issue in your current XML: **a unique key is not necessarily the same thing as a parent-child matching condition.**

## **1. Understanding your table relationships**

Your configuration describes this hierarchy:

```
TestRunProperty
    |
    +---- MOSS_table
    |       |
    |       +---- MOSS_table_body
```

The relationships should be:

| Table           | Destination     | Parent          | Primary key |
| --------------- | --------------- | --------------- | ----------- |
| TestRunProperty | TestRunProperty | None            | PropertyID  |
| MOSS            | SDA_MOSS        | TestRunProperty | MOSS_ID     |
| MOSS_table_body | SDA_MOSS_body   | MOSS            | MOSS_ID     |

One thing to correct: `MOSS_table_body` should reference the actual parent table's primary key, not automatically reuse the same `MOSS_ID` value as its own primary key.

## **2. Why you are getting duplicate-key errors**

Look at this configuration:

```
<UniqueKeys>
    <UniqueKey columns="PropertyID,TestRunID" />
    <UniqueKey columns="MOSS_Name,TestRunID" />
</UniqueKeys>
```

These should generally be interpreted as **alternative unique-key definitions (OR), not one combined key (AND).**

For example, a record is considered an existing record if either:

- `PropertyID + TestRunID` matches an existing record, OR
- `MOSS_Name + TestRunID` matches an existing record.

This is different from checking all four columns together.

There are three potential problems in your configuration:

**Problem A — MOSS uniqueness**

If one `PropertyID + TestRunID` can have multiple MOSS records, this constraint is incorrect:

```
<UniqueKey columns="PropertyID,TestRunID" />
```

It will prevent inserting the second MOSS record.

You probably want:

```
<UniqueKeys>
    <UniqueKey columns="MOSS_Name,TestRunID" />
</UniqueKeys>
```

**Problem B — MOSS_table_body relationship**

Your body table currently joins to MOSS using:

```
<Condition parentColumn="PropertyID" childColumn="PropertyID" />
<Condition parentColumn="TestRunID" childColumn="TestRunID" />
```

This could associate multiple MOSS parent records with the same body record.

If `MOSS_ID` is the foreign key in `MOSS_table_body`, use:

```
<Condition parentColumn="MOSS_ID" childColumn="MOSS_ID" />
```

You should retain the other conditions only if they are needed to enforce the relationship.

**Problem C — Primary key mismatch**

Your configuration says:

```
primaryKey="MOSS_ID"
```

But the columns say:

```
<Column source="MOSS_Body_ID" />
```

If `MOSS_Body_ID` is the actual primary key of the body table, correct the configuration:

```
primaryKey="MOSS_Body_ID"
```

Also verify whether `MOSS_ID` is an identity column or a foreign key in the body table.

## **3. Recommended C# SQL insertion approach**

I would use a generic insertion method rather than writing separate SQL statements for every table.

The following example demonstrates inserting a record only if it does not already exist, while retrieving the destination identity.

For example, inserting into `SDA_MOSS`:

```
INSERT INTO SDA_MOSS
(
    PropertyID,
    TestRunID,
    MOSS_Name
)
OUTPUT INSERTED.MOSS_ID
SELECT
    @PropertyID,
    @TestRunID,
    @MOSS_Name
WHERE NOT EXISTS
(
    SELECT 1
    FROM SDA_MOSS
    WHERE MOSS_Name = @MOSS_Name
      AND TestRunID = @TestRunID
);
```

If the record already exists, retrieve its identity instead:

```
SELECT MOSS_ID
FROM SDA_MOSS
WHERE MOSS_Name = @MOSS_Name
  AND TestRunID = @TestRunID;
```

This allows you to maintain the parent-child relationship without generating duplicate records.

## **4. C# implementation for MOSS**

Here is a parameterized C# implementation using `SqlConnection` and `SqlTransaction`.

```
private static int InsertOrGetMoss(
    SqlConnection connection,
    SqlTransaction transaction,
    int propertyId,
    int testRunId,
    string mossName)
{
    const string sql = @"
        DECLARE @MossId INT;

        SELECT @MossId = MOSS_ID
        FROM SDA_MOSS WITH (UPDLOCK, HOLDLOCK)
        WHERE MOSS_Name = @MOSS_Name
          AND TestRunID = @TestRunID;

        IF @MossId IS NULL
        BEGIN
            INSERT INTO SDA_MOSS
            (
                PropertyID,
                TestRunID,
                MOSS_Name
            )
            VALUES
            (
                @PropertyID,
                @TestRunID,
                @MOSS_Name
            );

            SET @MossId = CAST(SCOPE_IDENTITY() AS INT);
        END;

        SELECT @MossId;
    ";

    using var command = new SqlCommand(sql, connection, transaction);

    command.Parameters.Add("@PropertyID", SqlDbType.Int).Value = propertyId;
    command.Parameters.Add("@TestRunID", SqlDbType.Int).Value = testRunId;
    command.Parameters.Add("@MOSS_Name", SqlDbType.NVarChar, 255).Value = mossName;

    return Convert.ToInt32(command.ExecuteScalar());
}
```

The `UPDLOCK, HOLDLOCK` hints help prevent concurrent transactions from inserting the same logical record, provided the appropriate indexes and transaction isolation are in place.

## **5. Insert MOSS body records**

Assuming `MOSS_ID` in the body table is the foreign key referencing `SDA_MOSS.MOSS_ID`, the insertion would look like this:

```
private static int InsertMossBody(
    SqlConnection connection,
    SqlTransaction transaction,
    int mossId,
    int propertyId,
    int testRunId,
    string mossName)
{
    const string sql = @"
        DECLARE @BodyId INT;

        SELECT @BodyId = MOSS_Body_ID
        FROM SDA_MOSS_body WITH (UPDLOCK, HOLDLOCK)
        WHERE MOSS_ID = @MOSS_ID
          AND TestRunID = @TestRunID;

        IF @BodyId IS NULL
        BEGIN
            INSERT INTO SDA_MOSS_body
            (
                MOSS_ID,
                PropertyID,
                TestRunID,
                MOSS_Name
            )
            VALUES
            (
                @MOSS_ID,
                @PropertyID,
                @TestRunID,
                @MOSS_Name
            );

            SET @BodyId = CAST(SCOPE_IDENTITY() AS INT);
        END;

        SELECT @BodyId;
    ";

    using var command = new SqlCommand(sql, connection, transaction);

    command.Parameters.Add("@MOSS_ID", SqlDbType.Int).Value = mossId;
    command.Parameters.Add("@PropertyID", SqlDbType.Int).Value = propertyId;
    command.Parameters.Add("@TestRunID", SqlDbType.Int).Value = testRunId;
    command.Parameters.Add("@MOSS_Name", SqlDbType.NVarChar, 255).Value = mossName;

    return Convert.ToInt32(command.ExecuteScalar());
}
```

Adjust the body uniqueness condition to match the actual business rules. For example, if multiple body records can belong to one MOSS record, you need another column to distinguish them.

## **6. Important: Identity handling across SQLite and MSSQL**

Since your source is SQLite and your destination is MSSQL, you need to distinguish between source identity IDs and destination identity IDs.

For example:

**SQLite source**

PropertyID = 100

MOSS_ID = 200

**MSSQL destination**

PropertyID = 501

MOSS_ID = 801

Example only: destination identity values are generated independently.

Your C# code should maintain a mapping:

```
Dictionary<int, int> propertyIdMap = new();
Dictionary<int, int> mossIdMap = new();
```

For example:

```
propertyIdMap[sourcePropertyId] = destinationPropertyId;
mossIdMap[sourceMossId] = destinationMossId;
```

When inserting a child record, use the mapped destination parent ID, not the original SQLite ID.

This is particularly important when `identity="true"`.

## **7. My recommendation for your app.config**

I would make a few changes to your configuration:

| Table           | Recommended unique key                                                 |
| --------------- | ---------------------------------------------------------------------- |
| TestRunProperty | PropertyName, TestRunID (if PropertyName is unique per test run)       |
| MOSS            | MOSS_Name, TestRunID (if MOSS names are unique per test run)           |
| MOSS_table_body | A key that uniquely identifies each body record within its MOSS parent |

Do not automatically include primary identity columns in your business unique keys.

Also, your generic insertion engine should follow these rules:

1. `primaryKey` identifies the destination primary key.
2. `identity` determines whether MSSQL generates that key.
3. `UniqueKeys` defines alternative duplicate-detection keys.
4. `JoinConditions` determines parent-child relationships.
5. Parent identity mappings connect SQLite records to MSSQL records.

**One important distinction:** The code above demonstrates the insertion pattern, but your actual body-table schema needs to be verified before implementing the final generic engine.

## **8. One question about your MOSS_table_body**

Does your actual SQLite `MOSS_table_body` table contain a column named `MOSS_ID` that references `MOSS_table.MOSS_ID`, or does it only contain `MOSS_Body_ID`, `PropertyID`, `TestRunID`, and `MOSS_Name`?

This determines how we should build the generic parent-child join logic. Once that is clear, we can make your insertion engine work directly from `app.config` without writing separate SQL insertion methods for every table.
