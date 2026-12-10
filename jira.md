For this requirement, I recommend a **centralized&#x20;**`ConfigLoader`**&#x20;with immutable definition classes**.

The architecture would be:

1. `App.config` – stores definitions for multiple tables.
2. `TableDefinition` – represents one table and its metadata.
3. `ColumnDefinition` – represents individual columns.
4. `ConfigLoader` – reads the configuration once and creates all table definitions.
5. Other classes – access the loaded definitions through `ConfigLoader` without modifying them.

The important point is that `TableDefinition` and `ColumnDefinition` will have **get-only properties, with no setters at all**.

## **1. App.config**

You can store multiple table definitions in a custom configuration section.

### **2. TableDefinition and ColumnDefinition**

These are your application models. They do not depend on `System.Configuration`.

**TableDefinition.cs**

```

using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;

public sealed class TableDefinition
{
    public string Name { get; }
    public string Type { get; }
    public string SourceTable { get; }
    public string DestinationTable { get; }
    public string Parent { get; }
    public string PrimaryKey { get; }
    public bool Identity { get; }

    public IReadOnlyList<ColumnDefinition> Columns { get; }

    public TableDefinition(
        string name,
        string type,
        string sourceTable,
        string destinationTable,
        string parent,
        string primaryKey,
        bool identity,
        IEnumerable<ColumnDefinition> columns)
    {
        Name = name;
        Type = type;
        SourceTable = sourceTable;
        DestinationTable = destinationTable;
        Parent = parent;
        PrimaryKey = primaryKey;
        Identity = identity;

        Columns = new ReadOnlyCollection<ColumnDefinition>(
            columns.ToList());
    }
}

```

**ColumnDefinition.cs**

```

public sealed class ColumnDefinition
{
    public string Source { get; }

    public ColumnDefinition(string source)
    {
        Source = source;
    }
}

```

### **3. App.config**

Add a custom configuration section:

```

<?xml version="1.0" encoding="utf-8" ?>
<configuration>

  <configSections>
    <section name="tableDefinitions"
             type="MyApplication.Configuration.TableDefinitionsSection, MyApplication" />
  </configSections>

  <tableDefinitions>
    <tables>
      <add name="MOSS"
           type="Child"
           sourceTable="MOSS_table"
           destinationTable="SDA_MOSS"
           parent="TestRunProperty"
           primaryKey="MOSS_ID"
           identity="true">

        <columns>
          <add source="MOSS_ID" />
          <add source="PropertyID" />
          <add source="TestRunID" />
          <add source="MOSS_Name" />
        </columns>

      </add>

      <add name="TestRunProperty"
           type="Parent"
           sourceTable="TestRunProperty_table"
           destinationTable="SDA_TestRunProperty"
           primaryKey="PropertyID"
           identity="true">

        <columns>
          <add source="PropertyID" />
          <add source="TestRunID" />
          <add source="PropertyName" />
        </columns>

      </add>

    </tables>
  </tableDefinitions>

</configuration>

```

### **4. Configuration classes**

These classes are responsible only for reading `App.config`. They are separate from your immutable application models.

**TableDefinitionsSection.cs**

```

using System.Configuration;

namespace MyApplication.Configuration
{
    public class TableDefinitionsSection : ConfigurationSection
    {
        [ConfigurationProperty("tables", IsRequired = true)]
        public TableElementCollection Tables =>
            (TableElementCollection)this["tables"];
    }
}

```

**TableElement.cs**

```

using System.Configuration;

namespace MyApplication.Configuration
{
    public class TableElement : ConfigurationElement
    {
        [ConfigurationProperty("name", IsRequired = true)]
        public string Name => (string)this["name"];

        [ConfigurationProperty("type", IsRequired = true)]
        public string Type => (string)this["type"];

        [ConfigurationProperty("sourceTable", IsRequired = true)]
        public string SourceTable => (string)this["sourceTable"];

        [ConfigurationProperty("destinationTable", IsRequired = true)]
        public string DestinationTable => (string)this["destinationTable"];

        [ConfigurationProperty("parent")]
        public string Parent => (string)this["parent"];

        [ConfigurationProperty("primaryKey", IsRequired = true)]
        public string PrimaryKey => (string)this["primaryKey"];

        [ConfigurationProperty("identity", DefaultValue = false)]
        public bool Identity => (bool)this["identity"];

        [ConfigurationProperty("columns", IsRequired = true)]
        public ColumnElementCollection Columns =>
            (ColumnElementCollection)this["columns"];
    }
}

```

**TableElementCollection.cs**

```

using System.Configuration;

namespace MyApplication.Configuration
{
    [ConfigurationCollection(
        typeof(TableElement),
        AddItemName = "add")]
    public class TableElementCollection : ConfigurationElementCollection
    {
        protected override ConfigurationElement CreateNewElement()
        {
            return new TableElement();
        }

        protected override object GetElementKey(
            ConfigurationElement element)
        {
            return ((TableElement)element).Name;
        }

        public TableElement this[int index] =>
            (TableElement)BaseGet(index);

        public TableElement this[string name] =>
            (TableElement)BaseGet(name);
    }
}

```

**ColumnElement.cs**

```

using System.Configuration;

namespace MyApplication.Configuration
{
    public class ColumnElement : ConfigurationElement
    {
        [ConfigurationProperty("source", IsRequired = true)]
        public string Source => (string)this["source"];
    }
}

```

**ColumnElementCollection.cs**

```

using System.Configuration;

namespace MyApplication.Configuration
{
    [ConfigurationCollection(
        typeof(ColumnElement),
        AddItemName = "add")]
    public class ColumnElementCollection : ConfigurationElementCollection
    {
        protected override ConfigurationElement CreateNewElement()
        {
            return new ColumnElement();
        }

        protected override object GetElementKey(
            ConfigurationElement element)
        {
            return ((ColumnElement)element).Source;
        }

        public ColumnElement this[int index] =>
            (ColumnElement)BaseGet(index);
    }
}

```

## **5. ConfigLoader.cs**

This is the central class. It loads all table definitions once and converts configuration objects into immutable application objects.

```

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Configuration;
using System.Linq;

using MyApplication.Configuration;

public sealed class ConfigLoader
{
    private static readonly Lazy<ConfigLoader> _instance =
        new Lazy<ConfigLoader>(() => new ConfigLoader());

    public static ConfigLoader Instance => _instance.Value;

    private readonly IReadOnlyDictionary<string, TableDefinition>
        _tables;

    public IReadOnlyDictionary<string, TableDefinition> Tables =>
        _tables;

    private ConfigLoader()
    {
        var section =
            ConfigurationManager.GetSection("tableDefinitions")
            as TableDefinitionsSection;

        if (section == null)
            throw new ConfigurationErrorsException(
                "tableDefinitions section not found.");

        var tables = new Dictionary<string, TableDefinition>(
            StringComparer.OrdinalIgnoreCase);

        foreach (TableElement table in section.Tables)
        {
            var columns = table.Columns
                .Cast<ColumnElement>()
                .Select(c => new ColumnDefinition(c.Source))
                .ToList();

            var definition = new TableDefinition(
                name: table.Name,
                type: table.Type,
                sourceTable: table.SourceTable,
                destinationTable: table.DestinationTable,
                parent: table.Parent,
                primaryKey: table.PrimaryKey,
                identity: table.Identity,
                columns: columns
            );

            if (!tables.TryAdd(table.Name, definition))
            {
                throw new ConfigurationErrorsException(
                    $"Duplicate table definition: {table.Name}");
            }
        }

        _tables = new ReadOnlyDictionary<string, TableDefinition>(
            tables);
    }

    public TableDefinition GetTable(string name)
    {
        if (!_tables.TryGetValue(name, out var table))
        {
            throw new KeyNotFoundException(
                $"Table definition '{name}' was not found.");
        }

        return table;
    }
}

```

## **6. Using ConfigLoader in other classes**

Now any class in your application can access the table definitions.

**Example: DatabaseMappingService.cs**

```

public class DatabaseMappingService
{
    public void ProcessMoss()
    {
        // Get table definition
        TableDefinition table =
            ConfigLoader.Instance.GetTable("MOSS");

        Console.WriteLine(table.Name);
        Console.WriteLine(table.SourceTable);
        Console.WriteLine(table.DestinationTable);

        // Read columns
        foreach (var column in table.Columns)
        {
            Console.WriteLine(column.Source);
        }
    }
}

```

**Example: Access all tables**

```

foreach (var table in ConfigLoader.Instance.Tables.Values)
{
    Console.WriteLine(
        $"{table.Name}: {table.SourceTable} -> {table.DestinationTable}");

    foreach (var column in table.Columns)
    {
        Console.WriteLine($"  {column.Source}");
    }
}

```

## **7. Recommended project structure**

```

MyApplication/
│
├── App.config
│
├── Definitions/
│   ├── TableDefinition.cs
│   └── ColumnDefinition.cs
│
├── Configuration/
│   ├── TableDefinitionsSection.cs
│   ├── TableElement.cs
│   ├── TableElementCollection.cs
│   ├── ColumnElement.cs
│   └── ColumnElementCollection.cs
│
├── Loaders/
│   └── ConfigLoader.cs
│
├── Services/
│   └── DatabaseMappingService.cs
│
└── Program.cs

```

## **8. Final architecture**

**App.config**

Multiple table and column definitions

**ConfigLoader**

Loads once, validates and creates definitions

**Immutable TableDefinition Collection**

Read-only tables, columns and metadata

**Service A**

**Service B**

**Service C**

**A note about .NET:** This example uses `System.Configuration.ConfigurationManager`. For .NET 6/7/8+, install the `System.Configuration.ConfigurationManager` NuGet package. For .NET Framework, use its built-in configuration support.

**My recommendation for your framework:** Keep `ConfigLoader` as a singleton, load the configuration once, and expose only immutable definitions. I would also add `UniqueKeys` and `JoinConditions` to this same architecture so your original MOSS XML can be represented completely without changing how other classes consume the definitions.



---


Based on your uploaded `DataAggregator` code, I would make all definition classes **fully read-only**, not just `TableDefinition` and `ColumnMapping`.

Your current implementation uses public setters and mutable `List<T>` collections. We can replace those with:

- Get-only properties (`{ get; }`).
- Constructor-based initialization.
- `IReadOnlyList<T>` for collections.
- `ReadOnlyCollection<T>` to prevent modifications through collection references.
- `sealed` classes to prevent subclasses from introducing mutable behavior.

Importantly, your existing `AggregatorConfig.Load()` and validation logic will need small changes because the current parser uses object initializers and `.Add()`.

## **1. Immutable definition classes**

Replace your existing definition classes with the following.

**TableDefinition.cs, UniqueKeyDefinition.cs, JoinCondition.cs and ColumnMapping.cs**

```

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;

namespace DataAggregator
{
    public sealed class TableDefinition
    {
        public string Name { get; }
        public TableType Type { get; }
        public string SourceTable { get; }
        public string DestinationTable { get; }
        public string Parent { get; }

        public IReadOnlyList<string> PrimaryKey { get; }

        public bool Identity { get; }

        public IReadOnlyList<UniqueKeyDefinition> UniqueKeys { get; }

        public string JoinOperator { get; }

        public IReadOnlyList<JoinCondition> JoinConditions { get; }

        public IReadOnlyList<ColumnMapping> Columns { get; }

        public TableDefinition(
            string name,
            TableType type,
            string sourceTable,
            string destinationTable,
            string parent,
            IEnumerable<string> primaryKey,
            bool identity,
            IEnumerable<UniqueKeyDefinition> uniqueKeys,
            string joinOperator,
            IEnumerable<JoinCondition> joinConditions,
            IEnumerable<ColumnMapping> columns)
        {
            Name = name;
            Type = type;
            SourceTable = sourceTable;
            DestinationTable = destinationTable;
            Parent = parent;

            PrimaryKey = ReadOnly(primaryKey);

            Identity = identity;

            UniqueKeys = ReadOnly(uniqueKeys);

            JoinOperator = joinOperator;

            JoinConditions = ReadOnly(joinConditions);

            Columns = ReadOnly(columns);
        }

        private static IReadOnlyList<T> ReadOnly<T>(
            IEnumerable<T> items)
        {
            return new ReadOnlyCollection<T>(
                (items ?? Enumerable.Empty<T>()).ToList());
        }
    }

    public sealed class UniqueKeyDefinition
    {
        public IReadOnlyList<string> Columns { get; }

        public UniqueKeyDefinition(IEnumerable<string> columns)
        {
            Columns = new ReadOnlyCollection<string>(
                (columns ?? Enumerable.Empty<string>()).ToList());
        }
    }

    public sealed class JoinCondition
    {
        public string ParentColumn { get; }
        public string ChildColumn { get; }

        public JoinCondition(
            string parentColumn,
            string childColumn)
        {
            ParentColumn = parentColumn;
            ChildColumn = childColumn;
        }
    }

    public sealed class ColumnMapping
    {
        public string Source { get; }
        public string Destination { get; }

        public ColumnMapping(
            string source,
            string destination)
        {
            Source = source;
            Destination = destination;
        }
    }
}

```

## **2. Update ParseTable() in AggregatorConfig**

Because the properties are now get-only, you cannot use your previous object initializer:

```
var table = new TableDefinition
{
    Name = "...",
    Type = ...
};
```

Instead, create temporary collections, populate them, and pass them to the constructor.

Replace your existing `ParseTable()` with:

```

private static TableDefinition ParseTable(XElement element)
{
    string typeValue = RequiredAttribute(element, "type");

    if (!Enum.TryParse(
        typeValue,
        true,
        out TableType tableType))
    {
        throw new InvalidOperationException(
            $"Invalid table type '{typeValue}'.");
    }

    // Primary key
    var primaryKey = ParseColumns(
        (string)element.Attribute("primaryKey"));

    // Unique keys
    var uniqueKeys = new List<UniqueKeyDefinition>();

    XElement uniqueKeysElement = element.Element("UniqueKeys");

    if (uniqueKeysElement != null)
    {
        foreach (XElement uniqueElement
            in uniqueKeysElement.Elements("UniqueKey"))
        {
            uniqueKeys.Add(
                new UniqueKeyDefinition(
                    ParseColumns(
                        RequiredAttribute(uniqueElement, "columns"))
                ));
        }
    }

    // Backward compatibility
    string legacyUniqueKey =
        (string)element.Attribute("uniqueKey");

    if (!string.IsNullOrWhiteSpace(legacyUniqueKey))
    {
        uniqueKeys.Add(
            new UniqueKeyDefinition(
                ParseColumns(legacyUniqueKey)));
    }

    // Join conditions
    string joinOperator = "AND";

    var joinConditions = new List<JoinCondition>();

    XElement joinElement = element.Element("JoinConditions");

    if (joinElement != null)
    {
        joinOperator =
            ((string)joinElement.Attribute("operator") ?? "AND")
            .ToUpperInvariant();

        foreach (XElement condition
            in joinElement.Elements("Condition"))
        {
            joinConditions.Add(
                new JoinCondition(
                    RequiredAttribute(condition, "parentColumn"),
                    RequiredAttribute(condition, "childColumn")
                ));
        }
    }

    // Column mappings
    var columns = new List<ColumnMapping>();

    XElement columnsElement = element.Element("Columns");

    if (columnsElement != null)
    {
        foreach (XElement column
            in columnsElement.Elements("Column"))
        {
            string source =
                RequiredAttribute(column, "source");

            string destination =
                (string)column.Attribute("destination") ?? source;

            columns.Add(
                new ColumnMapping(source, destination));
        }
    }

    // Create immutable table definition
    return new TableDefinition(
        name: RequiredAttribute(element, "name"),
        type: tableType,
        sourceTable: RequiredAttribute(element, "sourceTable"),
        destinationTable: RequiredAttribute(element, "destinationTable"),
        parent: (string)element.Attribute("parent"),
        primaryKey: primaryKey,
        identity: ParseBooleanAttribute(element, "identity", false),
        uniqueKeys: uniqueKeys,
        joinOperator: joinOperator,
        joinConditions: joinConditions,
        columns: columns
    );
}

```

## **3. One change in ValidateKeyColumns()**

Your existing method accepts `List<string>`. Since `PrimaryKey` is now `IReadOnlyList<string>`, change its parameter:

```
private static void ValidateKeyColumns(
    TableDefinition table,
    IReadOnlyList<string> keyColumns,
    string keyType)
```

The rest of your validation logic can remain unchanged.

## **4. How to use the read-only definitions**

```
AggregatorConfig config =
    AggregatorConfig.Load("AggregatorConfig.xml");

TableDefinition table = config.Tables
    .First(t => t.Name == "MOSS");

// Read table attributes
Console.WriteLine(table.Name);
Console.WriteLine(table.SourceTable);
Console.WriteLine(table.DestinationTable);
Console.WriteLine(table.PrimaryKey[0]);

// Read columns
foreach (ColumnMapping column in table.Columns)
{
    Console.WriteLine(
        $"{column.Source} -> {column.Destination}");
}

// Read unique keys
foreach (UniqueKeyDefinition key in table.UniqueKeys)
{
    Console.WriteLine(string.Join(", ", key.Columns));
}

// Read join conditions
foreach (JoinCondition condition in table.JoinConditions)
{
    Console.WriteLine(
        $"{condition.ParentColumn} = {condition.ChildColumn}");
}
```

## **5. What is now protected?**

| Definition          | Get | Set | Modify collection |
| ------------------- | --- | --- | ----------------- |
| TableDefinition     | Yes | No  | No                |
| ColumnMapping       | Yes | No  | N/A               |
| UniqueKeyDefinition | Yes | No  | No                |
| JoinCondition       | Yes | No  | N/A               |
| PrimaryKey          | Yes | No  | No                |
| Columns             | Yes | No  | No                |
| UniqueKeys          | Yes | No  | No                |
| JoinConditions      | Yes | No  | No                |

**One additional recommendation:** Your `AggregatorConfig.Tables` property is still a mutable `List<TableDefinition>`. If you also want to prevent other classes from adding or removing table definitions after loading, convert that property to `IReadOnlyList<TableDefinition>` and initialize it with a `ReadOnlyCollection<TableDefinition>`.

This gives you a fully immutable configuration model: load once, validate once, and safely share the definitions across your application's services.



---

Below is the complete updated `AggregatorConfig` class based on your existing implementation and the immutable definition classes.

This version:

- Uses **get-only properties**.
- Exposes `Tables` as `IReadOnlyList<TableDefinition>`.
- Loads multiple tables from XML.
- Parses primary keys, unique keys, join conditions, and column mappings.
- Validates table definitions.
- Supports parent-child relationships.
- Provides dependency ordering.
- Prevents external modification of loaded collections.

## **AggregatorConfig.cs**

```

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Xml.Linq;

namespace DataAggregator
{
    public sealed class AggregatorConfig
    {
        public IReadOnlyList<TableDefinition> Tables { get; }

        private AggregatorConfig(IEnumerable<TableDefinition> tables)
        {
            Tables = new ReadOnlyCollection<TableDefinition>(
                tables.ToList());
        }

        // =========================================
        // LOAD CONFIGURATION
        // =========================================

        public static AggregatorConfig Load(string configPath)
        {
            if (!File.Exists(configPath))
            {
                throw new FileNotFoundException(
                    "Aggregator configuration was not found.",
                    configPath);
            }

            XDocument document = XDocument.Load(configPath);

            XElement aggregatorElement =
                document.Root?.Element("aggregator");

            if (aggregatorElement == null)
            {
                throw new InvalidOperationException(
                    "Missing <aggregator> configuration section.");
            }

            XElement tablesElement =
                aggregatorElement.Element("Tables");

            if (tablesElement == null)
            {
                throw new InvalidOperationException(
                    "Missing <Tables> element.");
            }

            var tables = new List<TableDefinition>();

            foreach (XElement element in tablesElement.Elements("Table"))
            {
                tables.Add(ParseTable(element));
            }

            var config = new AggregatorConfig(tables);

            config.Validate();

            return config;
        }

        // =========================================
        // PARSE TABLE
        // =========================================

        private static TableDefinition ParseTable(XElement element)
        {
            string typeValue = RequiredAttribute(element, "type");

            if (!Enum.TryParse(
                typeValue,
                true,
                out TableType tableType))
            {
                throw new InvalidOperationException(
                    $"Invalid table type '{typeValue}'.");
            }

            // Primary key
            var primaryKey = ParseColumns(
                (string)element.Attribute("primaryKey"));

            // Unique keys
            var uniqueKeys = new List<UniqueKeyDefinition>();

            XElement uniqueKeysElement = element.Element("UniqueKeys");

            if (uniqueKeysElement != null)
            {
                foreach (XElement uniqueElement
                    in uniqueKeysElement.Elements("UniqueKey"))
                {
                    uniqueKeys.Add(
                        new UniqueKeyDefinition(
                            ParseColumns(
                                RequiredAttribute(
                                    uniqueElement, "columns"))));
                }
            }

            // Backward compatibility with uniqueKey attribute
            string legacyUniqueKey =
                (string)element.Attribute("uniqueKey");

            if (!string.IsNullOrWhiteSpace(legacyUniqueKey))
            {
                uniqueKeys.Add(
                    new UniqueKeyDefinition(
                        ParseColumns(legacyUniqueKey)));
            }

            // Join conditions
            string joinOperator = "AND";

            var joinConditions = new List<JoinCondition>();

            XElement joinElement = element.Element("JoinConditions");

            if (joinElement != null)
            {
                joinOperator =
                    ((string)joinElement.Attribute("operator") ?? "AND")
                    .ToUpperInvariant();

                foreach (XElement condition
                    in joinElement.Elements("Condition"))
                {
                    joinConditions.Add(
                        new JoinCondition(
                            RequiredAttribute(
                                condition, "parentColumn"),
                            RequiredAttribute(
                                condition, "childColumn")));
                }
            }

            // Column mappings
            var columns = new List<ColumnMapping>();

            XElement columnsElement = element.Element("Columns");

            if (columnsElement != null)
            {
                foreach (XElement column
                    in columnsElement.Elements("Column"))
                {
                    string source =
                        RequiredAttribute(column, "source");

                    string destination =
                        (string)column.Attribute("destination") ?? source;

                    columns.Add(
                        new ColumnMapping(source, destination));
                }
            }

            return new TableDefinition(
                name: RequiredAttribute(element, "name"),
                type: tableType,
                sourceTable: RequiredAttribute(element, "sourceTable"),
                destinationTable: RequiredAttribute(element, "destinationTable"),
                parent: (string)element.Attribute("parent"),
                primaryKey: primaryKey,
                identity: ParseBooleanAttribute(
                    element, "identity", false),
                uniqueKeys: uniqueKeys,
                joinOperator: joinOperator,
                joinConditions: joinConditions,
                columns: columns
            );
        }

        // =========================================
        // HELPER METHODS
        // =========================================

        private static string RequiredAttribute(
            XElement element,
            string attributeName)
        {
            string value =
                (string)element.Attribute(attributeName);

            if (string.IsNullOrWhiteSpace(value))
            {
                throw new InvalidOperationException(
                    $"Element <{element.Name}> requires attribute " +
                    $"'{attributeName}'.");
            }

            return value.Trim();
        }

        private static bool ParseBooleanAttribute(
            XElement element,
            string attributeName,
            bool defaultValue)
        {
            string value =
                (string)element.Attribute(attributeName);

            if (string.IsNullOrWhiteSpace(value))
                return defaultValue;

            if (!bool.TryParse(value, out bool result))
            {
                throw new InvalidOperationException(
                    $"Invalid Boolean value '{value}' for " +
                    $"attribute '{attributeName}'.");
            }

            return result;
        }

        private static List<string> ParseColumns(string value)
        {
            if (string.IsNullOrWhiteSpace(value))
                return new List<string>();

            return value.Split(',')
                .Select(c => c.Trim())
                .Where(c => !string.IsNullOrWhiteSpace(c))
                .ToList();
        }

        // =========================================
        // VALIDATE CONFIGURATION
        // =========================================

        public void Validate()
        {
            var names = new HashSet<string>(
                StringComparer.OrdinalIgnoreCase);

            // First pass: individual table validation
            foreach (var table in Tables)
            {
                if (!names.Add(table.Name))
                {
                    throw new InvalidOperationException(
                        $"Duplicate table definition: {table.Name}");
                }

                if (!Enum.IsDefined(typeof(TableType), table.Type))
                {
                    throw new InvalidOperationException(
                        $"Invalid table type for '{table.Name}'.");
                }

                if (table.Type == TableType.Child &&
                    string.IsNullOrWhiteSpace(table.Parent))
                {
                    throw new InvalidOperationException(
                        $"Child table '{table.Name}' must define a parent.");
                }

                if (table.JoinOperator != "AND" &&
                    table.JoinOperator != "OR")
                {
                    throw new InvalidOperationException(
                        $"Invalid JoinConditions operator for " +
                        $"'{table.Name}'.");
                }

                if (table.Columns.Count == 0)
                {
                    throw new InvalidOperationException(
                        $"Table '{table.Name}' has no column mappings.");
                }

                // Destination column names must be unique
                var destinationColumns = new HashSet<string>(
                    StringComparer.OrdinalIgnoreCase);

                foreach (var column in table.Columns)
                {
                    if (!destinationColumns.Add(column.Destination))
                    {
                        throw new InvalidOperationException(
                            $"Duplicate destination column " +
                            $"'{column.Destination}' in '{table.Name}'.");
                    }
                }

                // Primary key validation
                ValidateKeyColumns(
                    table,
                    table.PrimaryKey,
                    "Primary key");

                // Identity validation
                if (table.Identity)
                {
                    if (table.PrimaryKey.Count != 1)
                    {
                        throw new InvalidOperationException(
                            $"Identity table '{table.Name}' must have " +
                            "exactly one primary key column.");
                    }
                }

                // Unique key validation
                foreach (var uniqueKey in table.UniqueKeys)
                {
                    ValidateKeyColumns(
                        table,
                        uniqueKey.Columns,
                        "Unique key");
                }

                // Parent and foreign key validation
                if (table.JoinConditions.Count > 0 &&
                    string.IsNullOrWhiteSpace(table.Parent))
                {
                    throw new InvalidOperationException(
                        $"Table '{table.Name}' defines JoinConditions " +
                        "but has no parent.");
                }

                if (!string.IsNullOrWhiteSpace(table.Parent) &&
                    table.JoinConditions.Count == 0)
                {
                    throw new InvalidOperationException(
                        $"Table '{table.Name}' defines a parent but " +
                        "has no JoinConditions.");
                }

                if (table.JoinConditions.Count > 0 &&
                    table.JoinOperator != "AND")
                {
                    throw new InvalidOperationException(
                        $"Foreign key for '{table.Name}' must use " +
                        "AND conditions. SQL Server foreign keys " +
                        "do not support OR relationships.");
                }

                foreach (var condition in table.JoinConditions)
                {
                    if (!destinationColumns.Contains(
                        condition.ChildColumn))
                    {
                        throw new InvalidOperationException(
                            $"Foreign key child column " +
                            $"'{condition.ChildColumn}' does not exist " +
                            $"in '{table.Name}'.");
                    }
                }
            }

            // Second pass: validate parent relationships
            foreach (var table in Tables)
            {
                if (string.IsNullOrWhiteSpace(table.Parent))
                    continue;

                TableDefinition parent = Tables.FirstOrDefault(
                    x => x.Name.Equals(
                        table.Parent,
                        StringComparison.OrdinalIgnoreCase));

                if (parent == null)
                {
                    throw new InvalidOperationException(
                        $"Parent '{table.Parent}' for table " +
                        $"'{table.Name}' was not defined.");
                }

                foreach (var condition in table.JoinConditions)
                {
                    if (!parent.Columns.Any(c =>
                        c.Destination.Equals(
                            condition.ParentColumn,
                            StringComparison.OrdinalIgnoreCase)))
                    {
                        throw new InvalidOperationException(
                            $"Parent column '{condition.ParentColumn}' " +
                            $"does not exist in '{parent.Name}'.");
                    }
                }

                // SQL Server requires referenced parent columns
                // to be a primary key or unique key.
                var parentColumns = table.JoinConditions
                    .Select(c => c.ParentColumn)
                    .ToHashSet(StringComparer.OrdinalIgnoreCase);

                bool validReference =
                    SameKey(parent.PrimaryKey, parentColumns) ||
                    parent.UniqueKeys.Any(u =>
                        SameKey(u.Columns, parentColumns));

                if (!validReference)
                {
                    throw new InvalidOperationException(
                        $"Foreign key for '{table.Name}' references " +
                        $"columns in '{parent.Name}' that are not " +
                        "a primary key or unique key.");
                }
            }
        }

        private static void ValidateKeyColumns(
            TableDefinition table,
            IReadOnlyList<string> keyColumns,
            string keyType)
        {
            if (keyColumns == null || keyColumns.Count == 0)
                return;

            if (keyColumns.Distinct(
                StringComparer.OrdinalIgnoreCase).Count()
                != keyColumns.Count)
            {
                throw new InvalidOperationException(
                    $"Duplicate columns in {keyType} of '{table.Name}'.");
            }

            foreach (string keyColumn in keyColumns)
            {
                if (!table.Columns.Any(c =>
                    c.Destination.Equals(
                        keyColumn,
                        StringComparison.OrdinalIgnoreCase)))
                {
                    throw new InvalidOperationException(
                        $"{keyType} column '{keyColumn}' " +
                        $"does not exist in '{table.Name}'.");
                }
            }
        }

        private static bool SameKey(
            IEnumerable<string> first,
            IEnumerable<string> second)
        {
            var firstSet = new HashSet<string>(
                first,
                StringComparer.OrdinalIgnoreCase);

            var secondSet = new HashSet<string>(
                second,
                StringComparer.OrdinalIgnoreCase);

            return firstSet.SetEquals(secondSet);
        }

        // =========================================
        // TABLE DEPENDENCY ORDER
        // =========================================

        public IReadOnlyList<TableDefinition>
            GetTablesInDependencyOrder()
        {
            var ordered = new List<TableDefinition>();

            var visited = new HashSet<string>(
                StringComparer.OrdinalIgnoreCase);

            var visiting = new HashSet<string>(
                StringComparer.OrdinalIgnoreCase);

            foreach (var table in Tables)
            {
                Visit(table, visited, visiting, ordered);
            }

            return new ReadOnlyCollection<TableDefinition>(ordered);
        }

        private void Visit(
            TableDefinition table,
            HashSet<string> visited,
            HashSet<string> visiting,
            List<TableDefinition> ordered)
        {
            if (visited.Contains(table.Name))
                return;

            if (!visiting.Add(table.Name))
            {
                throw new InvalidOperationException(
                    $"Circular table dependency detected at " +
                    $"'{table.Name}'.");
            }

            if (!string.IsNullOrWhiteSpace(table.Parent))
            {
                TableDefinition parent = Tables.First(
                    x => x.Name.Equals(
                        table.Parent,
                        StringComparison.OrdinalIgnoreCase));

                Visit(parent, visited, visiting, ordered);
            }

            visiting.Remove(table.Name);
            visited.Add(table.Name);
            ordered.Add(table);
        }
    }
}

```

## **2. Usage**

```
var config = AggregatorConfig.Load("AggregatorConfig.xml");

// Get all tables
foreach (var table in config.Tables)
{
    Console.WriteLine(table.Name);
}

// Get dependency order
var orderedTables = config.GetTablesInDependencyOrder();

// Find a specific table
var moss = config.Tables.First(
    t => t.Name.Equals(
        "MOSS",
        StringComparison.OrdinalIgnoreCase));
```

**Important:** This version preserves your original validation and parsing behavior. The definitions themselves must use the immutable classes from the previous response. The configuration loader creates the objects and then exposes them as read-only collections.
