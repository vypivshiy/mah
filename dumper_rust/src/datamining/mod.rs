pub mod config;
pub mod coordinator;
pub mod enums;
pub mod features;
pub mod logger;

pub use config::{
    derive_config_path, discover_config_dll, emit_config_json, extract_config,
    extract_config_blob, extract_config_candidate, extract_config_from_file,
    extract_config_value, format_config_json, try_extract_balanced, ConfigCandidate,
    DEFAULT_MIN_KEYS,
};
pub use coordinator::{
    build_metadata_snapshot, emit_metadata_json, format_metadata_json, DataminingCoordinator,
    MetadataMeta, MetadataPacketEntry, MetadataPolymorphicDiscriminator,
    MetadataPolymorphicRootEntry, MetadataSnapshot, MetadataSummary,
};
pub use enums::{
    create_buffer_string_resolver, default_categorizer, extract_dynamic_user_settings_table,
    extract_static_enum_tables, extract_static_enum_tables_from_buffer, extract_static_enums,
    extract_static_enums_from_buffer, extract_user_settings_defaults, scan_table_at,
    DiscoveredEnumTable, EnumTableForm, HelperDefaultKind, RawEnumEntry, RawEnumTable,
    StaticEnumCatalog, UserSettingsDefaultsCatalog,
};
pub use features::{
    extract_server_settings, extract_server_settings_features,
    extract_server_settings_from_source, extract_server_settings_from_source_with_model,
    locate_server_settings, ServerSettingsFeatures, SERVER_SETTINGS_DEMANGLED,
    SERVER_SETTINGS_MANGLED,
};
pub use logger::{
    extract_packet_name, normalize_source_path, split_function_name, LoggerAnalysisResult,
    LoggerAnalyzer, LoggerCallsite, PacketCatalogEntry, PacketHandlerInfo,
    DEFAULT_LOGGER_IAT_RVA,
};
