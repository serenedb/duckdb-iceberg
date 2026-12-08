#include "planning/deletes/iceberg_delete_candidate_index.hpp"

#include "duckdb/common/hive_partitioning.hpp"
#include "duckdb/common/types/hash.hpp"
#include "planning/pruning/iceberg_file_pruner.hpp"

namespace duckdb {

struct IcebergDeleteCandidateIndex::PartitionIndex {
	static HivePartitionKey MakeKey(vector<Value> values) {
		HivePartitionKey key;
		key.hash = 0;
		for (auto &value : values) {
			key.hash = CombineHash(key.hash, value.Hash());
		}
		key.values = std::move(values);
		return key;
	}

	void Add(vector<Value> values, idx_t entry_idx) {
		entries_by_group[MakeKey(std::move(values))].push_back(entry_idx);
	}

	optional_ptr<const vector<idx_t>> Lookup(vector<Value> values) const {
		auto entry = entries_by_group.find(MakeKey(std::move(values)));
		if (entry == entries_by_group.end()) {
			return nullptr;
		}
		return entry->second;
	}

	unordered_map<HivePartitionKey, vector<idx_t>, HivePartitionKey::Hash, HivePartitionKey::Equality>
	    entries_by_group;
};

IcebergDeleteCandidateIndex::~IcebergDeleteCandidateIndex() = default;

idx_t IcebergDeleteCandidateIndex::EstimatedIndexMemory() const {
	idx_t size = sizeof(*this) + partition_fields.capacity() * sizeof(uint64_t) +
	             partition_types.capacity() * sizeof(LogicalType) +
	             (unreferenced.capacity() + fallback.capacity()) * sizeof(idx_t);
	for (auto &type : partition_types) {
		size += 64 + type.ToString().size();
	}
	size += by_referenced_path.bucket_count() * sizeof(void *);
	for (auto &bucket : by_referenced_path) {
		size += sizeof(bucket) + 3 * sizeof(void *) + bucket.first.capacity() + 1 +
		        bucket.second.capacity() * sizeof(idx_t);
	}
	if (by_partition) {
		size += sizeof(PartitionIndex) + by_partition->entries_by_group.bucket_count() * sizeof(void *);
		for (auto &bucket : by_partition->entries_by_group) {
			size += sizeof(bucket) + 3 * sizeof(void *) + bucket.first.values.capacity() * sizeof(Value) +
			        bucket.second.capacity() * sizeof(idx_t);
			for (auto &value : bucket.first.values) {
				if (!value.IsNull() && value.type().InternalType() == PhysicalType::VARCHAR) {
					size += 64 + StringValue::Get(value).size();
				}
			}
		}
	}
	return size;
}

static bool CanGroupPartitionType(const LogicalType &type) {
	// Preserve the conservative type contract: comparing unlike values can
	// coerce them, while native groups require one exact logical type per column.
	switch (type.id()) {
	case LogicalTypeId::BOOLEAN:
	case LogicalTypeId::INTEGER:
	case LogicalTypeId::BIGINT:
	case LogicalTypeId::FLOAT:
	case LogicalTypeId::DOUBLE:
	case LogicalTypeId::DATE:
	case LogicalTypeId::TIME:
	case LogicalTypeId::TIMESTAMP:
	case LogicalTypeId::TIMESTAMP_TZ:
	case LogicalTypeId::TIMESTAMP_NS:
	case LogicalTypeId::DECIMAL:
	case LogicalTypeId::VARCHAR:
	case LogicalTypeId::BLOB:
	case LogicalTypeId::UUID:
		return true;
	default:
		return false;
	}
}

IcebergDeleteCandidateIndex::IcebergDeleteCandidateIndex(vector<IcebergManifestEntry> entries_p,
                                                         const IcebergPartitionSpec &spec)
    : IcebergDeleteCandidateIndex(make_shared_ptr<const vector<IcebergManifestEntry>>(std::move(entries_p)), spec) {
}

IcebergDeleteCandidateIndex::IcebergDeleteCandidateIndex(shared_ptr<const vector<IcebergManifestEntry>> entries_p,
                                                         const IcebergPartitionSpec &spec)
    : entries(std::move(entries_p)), spec_id(spec.spec_id) {
	if (!spec.IsUnpartitioned()) {
		for (auto &field : spec.fields) {
			partition_fields.push_back(field.partition_field_id);
			partition_types.emplace_back(LogicalType::SQLNULL);
		}
	}
	for (idx_t entry_idx = 0; entry_idx < entries->size(); entry_idx++) {
		auto &entry = (*entries)[entry_idx];
		if (entry.status == IcebergManifestEntryStatusType::DELETED) {
			continue;
		}
		auto &file = entry.data_file;
		auto referenced_data_file = file.SingleReferencedDataFile();
		if (referenced_data_file) {
			by_referenced_path[*referenced_data_file].push_back(entry_idx);
			continue;
		}
		unreferenced.push_back(entry_idx);
		if (partition_fields.empty()) {
			continue;
		}
		auto values = IcebergFilePruner::PartitionValueMap(file);
		for (idx_t i = 0; i < partition_fields.size(); i++) {
			auto value = values.find(partition_fields[i]);
			if (partition_types[i].id() == LogicalTypeId::SQLNULL && value != values.end() &&
			    !value->second.get().IsNull()) {
				partition_types[i] = value->second.get().type();
			}
		}
	}
	if (partition_fields.empty()) {
		return;
	}

	// Fix the type of every column before inserting any keys, including keys
	// whose first entries were NULL. Unsupported or inconsistent entries stay local.
	for (auto entry_idx : unreferenced) {
		auto values = IcebergFilePruner::PartitionValueMap((*entries)[entry_idx].data_file);
		vector<Value> key;
		if (TryPartitionKey(values, key)) {
			if (!by_partition) {
				by_partition = make_uniq<PartitionIndex>();
			}
			by_partition->Add(std::move(key), entry_idx);
		} else {
			fallback.push_back(entry_idx);
		}
	}
}

bool IcebergDeleteCandidateIndex::TryPartitionKey(const partition_value_map_t &values, vector<Value> &key) const {
	for (idx_t i = 0; i < partition_fields.size(); i++) {
		auto value = values.find(partition_fields[i]);
		if (value == values.end()) {
			return false;
		}
		if (partition_types[i].id() != LogicalTypeId::SQLNULL && !CanGroupPartitionType(partition_types[i])) {
			return false;
		}
		auto &v = value->second.get();
		if (!v.IsNull() && (v.type() != partition_types[i] || !CanGroupPartitionType(v.type()))) {
			return false;
		}
		key.push_back(v.IsNull() ? Value(partition_types[i]) : v);
	}
	return true;
}

vector<reference<const vector<idx_t>>>
IcebergDeleteCandidateIndex::Lookup(const string &original_data_path, int32_t data_spec_id,
                                    const partition_value_map_t &partition_values) const {
	vector<reference<const vector<idx_t>>> result;
	auto referenced = by_referenced_path.find(original_data_path);
	if (referenced != by_referenced_path.end()) {
		result.push_back(referenced->second);
	}
	if (unreferenced.empty()) {
		return result;
	}
	if (partition_fields.empty()) {
		result.push_back(unreferenced);
	} else if (data_spec_id == spec_id) {
		vector<Value> key;
		if (!TryPartitionKey(partition_values, key)) {
			result.push_back(unreferenced);
		} else {
			auto partition = by_partition ? by_partition->Lookup(std::move(key)) : nullptr;
			if (partition) {
				result.push_back(*partition);
			}
			if (!fallback.empty()) {
				result.push_back(fallback);
			}
		}
	}
	return result;
}

} // namespace duckdb
