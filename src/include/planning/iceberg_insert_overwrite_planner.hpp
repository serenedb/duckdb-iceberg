#pragma once

namespace duckdb {
class DatabaseInstance;

//! Registers the planner hooks that carry an INSERT OVERWRITE to the insert operator
void RegisterIcebergInsertOverwrite(DatabaseInstance &db);

} // namespace duckdb
