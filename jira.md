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
