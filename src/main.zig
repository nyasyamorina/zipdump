const builtin = @import("builtin");
const std = @import("std");


const is_le = builtin.cpu.arch.endian() == .little;
const is_debug = builtin.mode == .Debug;
const is_safe = builtin.mode == .Debug or builtin.mode == .ReleaseSafe;

const invalid_abs_pos = "<invalid>";
const eof = "<end of file>";
const none = "<none>";
const unknown = "<unknown>";
const encrypted = "<encrypted>";

var gpa = if (is_safe) std.heap.DebugAllocator(.{}).init else void {};
const allocator = if (is_safe) gpa.allocator() else std.heap.smp_allocator;

var cwd: std.fs.Dir = undefined;

var stdout_buf: []u8 = undefined;
var stdout_writer: std.fs.File.Writer = undefined;
var stdout: *std.Io.Writer = undefined;

fn init() !void {
    errdefer _ = if (is_safe) gpa.deinit();

    cwd = std.fs.cwd();

    stdout_buf = try allocator.alloc(u8, 4 * 1024);
    errdefer allocator.free(stdout_buf);
    const stdout_file = std.fs.File.stdout();
    stdout_writer = stdout_file.writer(stdout_buf);
    stdout = &stdout_writer.interface;
}
fn deinit() void {
    stdout.flush() catch {};
    allocator.free(stdout_buf);

    if (is_safe) _ = gpa.deinit();
}


pub fn main() !void {
    try init();
    defer deinit();

    const file_path_arg = try getFilePathArg();
    defer allocator.free(file_path_arg);

    const file = cwd.openFile(file_path_arg, .{}) catch |err| {
        std.log.err("failed to open file \"{s}\": {t}", .{file_path_arg, err});
        return err;
    };

    var finder: Finder = try .find(file);
    defer finder.deinit();

    for (finder.end_record_infos.items)    |info| try info.dump();
    for (finder.end_locator64_infos.items) |info| try info.dump();
    for (finder.end_record64_infos.items)  |info| try info.dump();
    for (finder.cd_header_infos.items)     |info| try info.dump();
    for (finder.local_header_infos.items)  |info| try info.dump();
    try stdout.writeAll("\n ========== End ========== \n");
}


fn getFilePathArg() ![]const u8 {
    var arg_iter = try std.process.argsWithAllocator(allocator);
    defer arg_iter.deinit();
    if (!arg_iter.skip()) unreachable;
    const file_path_arg = arg_iter.next() orelse {
        std.log.err("must provide one path into command line argument", .{});
        return error.MissingArgument;
    };
    if (arg_iter.skip()) {
        std.log.err("must provide only \"one\" path into command line argument", .{});
        return error.TooManyArguments;
    }

    return allocator.dupe(u8, file_path_arg);
}


const GeneralPurposeFlags = packed struct(u16) {
    encrypted: bool,
    _for_compression_method: u2,
    using_descriptor: bool,
    _for_deflate: u1,
    compressed_patched_data: bool,
    strong_encryption: bool,
    _unsed: u4,
    utf_8: bool,
    _for_enhanced_compression: u1,
    central_directory_encrypted: bool,
    _for_pkware: u2,
};

const CompressionMethod = enum(u16) {
    store = 0,
    shrunk = 1,
    compression_factor_1 = 2,
    compression_factor_2 = 3,
    compression_factor_3 = 4,
    compression_factor_4 = 5,
    implode = 6,
    tokenizing = 7,
    deflate = 8,
    deflate64 = 9,
    // PKWARE Data Compression Library Imploding (old IBM TERSE) = 10
    bzip2 = 12,
    lzma = 14,
    cmpsc = 16,
    ibm_terse = 18,
    lz77 = 19,
    zstd = 93,
    mp3 = 94,
    xz = 95,
    jpeg = 96,
    wav_pack = 97,
    ppmd = 98,
    ae_x_encrypted = 99,
    _,
};

const EncryptionMethod = enum(u16) {
    des = 0x6601,
    rc2_old = 0x6602,
    @"3des_168" = 0x6603,
    @"3des_112" = 0x6609,
    aes_128 = 0x660E,
    aes_192 = 0x660F,
    aes_256 = 0x6610,
    rc2_new = 0x6702,
    blowfish = 0x6720,
    towfish = 0x6721,
    rc4 = 0x6801,
    unknown = 0xFFFF,
    _,
};

const EncryptionKeyLength = enum(u16) {
    @"448_bits" = 32,
    _,
};

const EncryptionFlags = packed struct(u16) {
    decryption: bool,
    certification: bool,
    _: u14,
};

const HashMethod = enum(u16) {
    none = 0x0000,
    crc32 = 0x0001,
    md5 = 0x8003,
    sha1 = 0x8004,
    ripemd160 = 0x8007,
    sha256 = 0x800C,
    sha384 = 0x800D,
    sha512 = 0x800E,
    _,
};

const EndRecord64Version2 = extern struct {
    compression_method: CompressionMethod align(1),
    compressed_size: u64 align(1),
    uncompressed_size: u64 align(1),
    encrypt_methood: EncryptionMethod align(1),
    encrypt_key_len: EncryptionKeyLength align(1),
    encrypt_flags: EncryptionFlags align(1),
    hash_method: HashMethod align(1),
    hash_len: u16 align(1),
};

const InternalFileAttributes = packed struct(u16) {
    text_file: bool,
    _: u15,
};


const LocalFileHeaderInfo = struct {
    pos: u64,
    header: std.zip.LocalFileHeader,
    filename: []const u8,
    extra: []const u8,

    fn init(pos: u64, data: []const u8, end_reached: bool) !?LocalFileHeaderInfo {
        if (data.len < @sizeOf(std.zip.LocalFileHeader)) return null;
        var header = std.mem.bytesToValue(std.zip.LocalFileHeader, data);
        if (!is_le) std.mem.byteSwapAllFields(std.zip.LocalFileHeader, &header);

        var left_over = data[@sizeOf(std.zip.LocalFileHeader) ..];
        if (!end_reached) {
            const total_len = @as(u32, header.filename_len) + @as(u32, header.extra_len);
            if (left_over.len < total_len) return null;
        }

        const filename = try dupeShort(left_over, header.filename_len, end_reached) orelse unreachable;
        errdefer allocator.free(filename);

        left_over = left_over[filename.len ..];
        const extra = try dupeShort(left_over, header.extra_len, end_reached) orelse unreachable;
        errdefer allocator.free(extra);

        return .{
            .pos = pos,
            .header = header,
            .filename = filename,
            .extra = extra,
        };
    }

    fn deinit(self: LocalFileHeaderInfo) void {
        allocator.free(self.filename);
        allocator.free(self.extra);
    }

    fn dump(self: LocalFileHeaderInfo) !void {
        const h = self.header;
        try stdout.print("\n`{s}` (0x{X:016})\n", .{@typeName(std.zip.LocalFileHeader), self.pos});

        const signature_base                 = "signature";
        const version_needed_to_extract_base = "version needed to extract";
        const flags_base                     = "flags";
        const compression_method_base        = "compression method";
        const last_modification_time_base    = "modification time";
        const crc32_base                     = "crc32";
        const compressed_size_base           = "compressed size";
        const uncompressed_size_base         = "uncompressed size";
        const filename_len_base              = "file name length";
        const extra_len_base                 = "extra data length";

        const max_base_len = @max(signature_base.len, version_needed_to_extract_base.len, flags_base.len, compression_method_base.len, compressed_size_base.len, uncompressed_size_base.len, last_modification_time_base.len, crc32_base.len, filename_len_base.len, extra_len_base.len);

        const signature                 = "  " ++ signature_base                 ++ ": " ++ " " ** (max_base_len - signature_base                .len);
        const version_needed_to_extract = "  " ++ version_needed_to_extract_base ++ ": " ++ " " ** (max_base_len - version_needed_to_extract_base.len);
        const flags                     = "  " ++ flags_base                     ++ ": " ++ " " ** (max_base_len - flags_base                    .len);
        const compression_method        = "  " ++ compression_method_base        ++ ": " ++ " " ** (max_base_len - compression_method_base       .len);
        const last_modification_time    = "  " ++ last_modification_time_base    ++ ": " ++ " " ** (max_base_len - last_modification_time_base   .len);
        const crc32                     = "  " ++ crc32_base                     ++ ": " ++ " " ** (max_base_len - crc32_base                    .len);
        const compressed_size           = "  " ++ compressed_size_base           ++ ": " ++ " " ** (max_base_len - compressed_size_base          .len);
        const uncompressed_size         = "  " ++ uncompressed_size_base         ++ ": " ++ " " ** (max_base_len - uncompressed_size_base        .len);
        const filename_len              = "  " ++ filename_len_base              ++ ": " ++ " " ** (max_base_len - filename_len_base             .len);
        const extra_len                 = "  " ++ extra_len_base                 ++ ": " ++ " " ** (max_base_len - extra_len_base                .len);


        const gpf: GeneralPurposeFlags = @bitCast(h.flags);
        const cm: CompressionMethod = @enumFromInt(@intFromEnum(h.compression_method));
        if (gpf.central_directory_encrypted) {
            if (!(@intFromEnum(cm) == 0 and h.last_modification_time == 0 and h.last_modification_date == 0 and h.crc32 == 0 and h.compressed_size == 0 and h.uncompressed_size == 0)) {
                try stdout.writeAll("  - does not meet specification of central directory encryption\n");
            }
        }
        if (gpf.using_descriptor and !gpf.central_directory_encrypted) {
            try stdout.writeAll("  - using data descriptor, the value of " ++ crc32_base ++ ", " ++ compressed_size_base ++ " and " ++ uncompressed_size_base ++ " here maybe not correct");
        }

        try stdout.writeAll(signature);
        try stdout.print("0x{X:08}\n", .{bytesToNative(u32, &h.signature)});

        try stdout.writeAll(version_needed_to_extract);
        try stdout.print("{d}.{d}\n", .{h.version_needed_to_extract / 10, h.version_needed_to_extract % 10});

        try stdout.writeAll(flags);
        if(!try printFlags(gpf)) try stdout.writeAll(none);
        try stdout.print(" (0x{X:04})\n", .{@as(u16, @bitCast(h.flags))});

        try stdout.writeAll(compression_method);
        if (gpf.central_directory_encrypted and @intFromEnum(cm) == 0) {
            try stdout.writeAll(encrypted);
        } else {
            switch (cm) {
                _ => try stdout.writeAll(unknown),
                else => try stdout.print("{s}", .{@tagName(cm)}),
            }
            try stdout.print(" ({d})", .{@intFromEnum(cm)});
        }
        try stdout.writeAll("\n");

        try stdout.writeAll(last_modification_time);
        if (gpf.central_directory_encrypted and h.last_modification_date == 0) {
            try stdout.writeAll(encrypted);
        } else {
            try printMsDosTime(h.last_modification_time, h.last_modification_date);
        }
        try stdout.writeAll("\n");

        try stdout.writeAll(crc32);
        if (gpf.central_directory_encrypted and h.crc32 == 0) {
            try stdout.writeAll(encrypted);
        } else {
            try stdout.print("0x{X:08}", .{h.crc32});
        }
        try stdout.writeAll("\n");

        try stdout.writeAll(compressed_size);
        if (gpf.central_directory_encrypted and h.compressed_size == 0) {
            try stdout.writeAll(encrypted);
        } else {
            try stdout.print("{d}", .{h.compressed_size});
        }
        try stdout.writeAll("\n");

        try stdout.writeAll(uncompressed_size);
        if (gpf.central_directory_encrypted and h.uncompressed_size == 0) {
            try stdout.writeAll(encrypted);
        } else {
            try stdout.print("{d}", .{h.uncompressed_size});
        }
        try stdout.writeAll("\n");

        try stdout.writeAll(filename_len);
        try stdout.print("{d}\n", .{h.filename_len});

        try stdout.writeAll(extra_len);
        try stdout.print("{d}\n", .{h.extra_len});

        if (gpf.central_directory_encrypted) {
            try stdout.writeAll("  file name: " ++ encrypted);
        } else {
            try stdout.print("  file name: \"{s}\"{s}", .{self.filename, if (self.filename.len < h.filename_len) eof else ""});
        }
        try stdout.writeAll("\n");

        try stdout.writeAll("  extra data: ");
        try printExtraFields(self.extra, h.extra_len);
        try stdout.print("{s}\n", .{if (self.extra.len < h.extra_len) eof else ""});
    }

    const List = std.ArrayList(LocalFileHeaderInfo);
    fn deinitList(list: *List) void {
        for (list.items) |self| self.deinit();
        list.deinit(allocator);
    }
};

const CentralDirectoryFileHeaderInfo = struct {
    pos: u64,
    header: std.zip.CentralDirectoryFileHeader,
    filename: []const u8,
    extra: []const u8,
    comment: []const u8,

    fn init(pos: u64, data: []const u8, end_reached: bool) !?CentralDirectoryFileHeaderInfo {
        if (data.len < @sizeOf(std.zip.CentralDirectoryFileHeader)) return null;
        var header = std.mem.bytesToValue(std.zip.CentralDirectoryFileHeader, data);
        if (!is_le) std.mem.byteSwapAllFields(std.zip.CentralDirectoryFileHeader, &header);

        var left_over = data[@sizeOf(std.zip.CentralDirectoryFileHeader) ..];
        if (!end_reached) {
            const total_len = @as(u32, header.filename_len) + @as(u32, header.extra_len) + @as(u32, header.comment_len);
            if (left_over.len < total_len) return null;
        }

        const filename = try dupeShort(left_over, header.filename_len, end_reached) orelse unreachable;
        errdefer allocator.free(filename);

        left_over = left_over[filename.len ..];
        const extra = try dupeShort(left_over, header.extra_len, end_reached) orelse unreachable;
        errdefer allocator.free(extra);

        left_over = left_over[extra.len ..];
        const comment = try dupeShort(left_over, header.comment_len, end_reached) orelse unreachable;
        errdefer allocator.free(comment);

        return .{
            .pos = pos,
            .header = header,
            .filename = filename,
            .extra = extra,
            .comment = comment,
        };
    }

    fn deinit(self: CentralDirectoryFileHeaderInfo) void {
        allocator.free(self.filename);
        allocator.free(self.extra);
        allocator.free(self.comment);
    }

    fn dump(self: CentralDirectoryFileHeaderInfo) !void {
        const h = self.header;
        try stdout.print("\n`{s}` (0x{X:016})\n", .{@typeName(std.zip.CentralDirectoryFileHeader), self.pos});

        const signature_base                 = "signature";
        const version_made_by_base           = "version made by";
        const version_needed_to_extract_base = "version needed to extract";
        const flags_base                     = "flags";
        const compression_method_base        = "compression method";
        const last_modification_time_base    = "modification time";
        const crc32_base                     = "crc32";
        const compressed_size_base           = "compressed size";
        const uncompressed_size_base         = "uncompressed size";
        const filename_len_base              = "file name length";
        const extra_len_base                 = "extra data length";
        const comment_len_base               = "comment length";
        const disk_number_base               = "start at disk number";
        const internal_file_attributes_base  = "internal file attributes";
        const external_file_attributes_base  = "external file attributes";
        const local_file_header_offset_base  = "local file header position";

        const max_base_len = @max(signature_base.len, disk_number_base.len, version_made_by_base.len, version_needed_to_extract_base.len, flags_base.len, compression_method_base.len, compressed_size_base.len, uncompressed_size_base.len, last_modification_time_base.len, crc32_base.len, filename_len_base.len, extra_len_base.len, comment_len_base.len, disk_number_base.len, internal_file_attributes_base.len, external_file_attributes_base.len, local_file_header_offset_base.len);

        const signature                 = "  " ++ signature_base                 ++ ": " ++ " " ** (max_base_len - signature_base                .len);
        const version_made_by           = "  " ++ version_made_by_base           ++ ": " ++ " " ** (max_base_len - version_made_by_base          .len);
        const version_needed_to_extract = "  " ++ version_needed_to_extract_base ++ ": " ++ " " ** (max_base_len - version_needed_to_extract_base.len);
        const flags                     = "  " ++ flags_base                     ++ ": " ++ " " ** (max_base_len - flags_base                    .len);
        const compression_method        = "  " ++ compression_method_base        ++ ": " ++ " " ** (max_base_len - compression_method_base       .len);
        const last_modification_time    = "  " ++ last_modification_time_base    ++ ": " ++ " " ** (max_base_len - last_modification_time_base   .len);
        const crc32                     = "  " ++ crc32_base                     ++ ": " ++ " " ** (max_base_len - crc32_base                    .len);
        const compressed_size           = "  " ++ compressed_size_base           ++ ": " ++ " " ** (max_base_len - compressed_size_base          .len);
        const uncompressed_size         = "  " ++ uncompressed_size_base         ++ ": " ++ " " ** (max_base_len - uncompressed_size_base        .len);
        const filename_len              = "  " ++ filename_len_base              ++ ": " ++ " " ** (max_base_len - filename_len_base             .len);
        const extra_len                 = "  " ++ extra_len_base                 ++ ": " ++ " " ** (max_base_len - extra_len_base                .len);
        const comment_len               = "  " ++ comment_len_base               ++ ": " ++ " " ** (max_base_len - comment_len_base              .len);
        const disk_number               = "  " ++ disk_number_base               ++ ": " ++ " " ** (max_base_len - disk_number_base              .len);
        const internal_file_attributes  = "  " ++ internal_file_attributes_base  ++ ": " ++ " " ** (max_base_len - internal_file_attributes_base .len);
        const external_file_attributes  = "  " ++ external_file_attributes_base  ++ ": " ++ " " ** (max_base_len - external_file_attributes_base .len);
        const local_file_header_offset  = "  " ++ local_file_header_offset_base  ++ ": " ++ " " ** (max_base_len - local_file_header_offset_base .len);


        try stdout.writeAll(signature);
        try stdout.print("0x{X:08}\n", .{bytesToNative(u32, &h.signature)});

        try stdout.writeAll(version_made_by);
        try stdout.print("{d}.{d}\n", .{h.version_made_by / 10, h.version_made_by % 10});

        try stdout.writeAll(version_needed_to_extract);
        try stdout.print("{d}.{d}\n", .{h.version_needed_to_extract / 10, h.version_needed_to_extract % 10});

        try stdout.writeAll(flags);
        if(!try printFlags(@as(GeneralPurposeFlags, @bitCast(h.flags)))) try stdout.writeAll(none);
        try stdout.print(" (0x{X:04})\n", .{@as(u16, @bitCast(h.flags))});

        try stdout.writeAll(compression_method);
        switch (h.compression_method) {
            _ => try stdout.writeAll(unknown),
            else => try stdout.print("{s}", .{@tagName(h.compression_method)}),
        }
        try stdout.print(" ({d})\n", .{@intFromEnum(h.compression_method)});

        try stdout.writeAll(last_modification_time);
        try printMsDosTime(h.last_modification_time, h.last_modification_date);
        try stdout.writeAll("\n");

        try stdout.writeAll(crc32);
        try stdout.print("0x{X:08}\n", .{h.crc32});

        try stdout.writeAll(compressed_size);
        try stdout.print("{d}\n", .{h.compressed_size});

        try stdout.writeAll(uncompressed_size);
        try stdout.print("{d}\n", .{h.uncompressed_size});

        try stdout.writeAll(filename_len);
        try stdout.print("{d}\n", .{h.filename_len});

        try stdout.writeAll(extra_len);
        try stdout.print("{d}\n", .{h.extra_len});

        try stdout.writeAll(comment_len);
        try stdout.print("{d}\n", .{h.comment_len});

        try stdout.writeAll(disk_number);
        try stdout.print("{d}\n", .{h.disk_number});

        try stdout.writeAll(internal_file_attributes);
        if(!try printFlags(@as(InternalFileAttributes, @bitCast(h.internal_file_attributes)))) try stdout.writeAll(none);
        try stdout.print(" 0x{X:04}\n", .{h.internal_file_attributes});

        try stdout.writeAll(external_file_attributes);
        try stdout.print("0x{X:08}\n", .{h.external_file_attributes});

        try stdout.writeAll(local_file_header_offset);
        if (isN1(h.local_file_header_offset)) {
            try stdout.print("-1\n", .{});
        } else {
            try stdout.print("0x{X:016}\n", .{h.local_file_header_offset});
        }

        try stdout.print("  file name: \"{s}\"{s}\n", .{self.filename, if (self.filename.len < h.filename_len) eof else ""});

        try stdout.writeAll("  extra data: ");
        try printExtraFields(self.extra, h.extra_len);
        try stdout.print("{s}\n", .{if (self.extra.len < h.extra_len) eof else ""});

        try stdout.writeAll("  comment: ");
        if (h.comment_len == 0) {
            try stdout.writeAll(none);
        } else {
            try stdout.print("\"\"\"\n{s}\n\"\"\"{s}", .{self.comment, if (self.comment.len < h.comment_len) eof else ""});
        }
        try stdout.writeAll("\n");
    }

    const List = std.ArrayList(CentralDirectoryFileHeaderInfo);
    fn deinitList(list: *List) void {
        for (list.items) |self| self.deinit();
        list.deinit(allocator);
    }
};

const EndRecordInfo = struct {
    pos: u64,
    end_record: std.zip.EndRecord,
    comment: []const u8,

    fn init(pos: u64, data: []const u8, end_reached: bool) !?EndRecordInfo {
        if (data.len < @sizeOf(std.zip.EndRecord)) return null;
        var end_record = std.mem.bytesToValue(std.zip.EndRecord, data);
        if (!is_le) std.mem.byteSwapAllFields(std.zip.EndRecord, &end_record);

        const left_over = data[@sizeOf(std.zip.EndRecord) ..];
        const comment = try dupeShort(left_over, end_record.comment_len, end_reached) orelse return null;
        errdefer allocator.free(comment);

        return .{
            .pos = pos,
            .end_record = end_record,
            .comment = comment,
        };
    }

    fn deinit(self: EndRecordInfo) void {
        allocator.free(self.comment);
    }

    fn dump(self: EndRecordInfo) !void {
        const r = self.end_record;
        try stdout.print("\n`{s}` (0x{X:016})\n", .{@typeName(std.zip.EndRecord), self.pos});

        if (isN1(r.disk_number) or isN1(r.central_directory_disk_number) or isN1(r.record_count_disk) or isN1(r.record_count_total) or isN1(r.central_directory_size) or isN1(r.central_directory_offset)) {
            try stdout.print(
                "  - using zip64, looking for `{s}` (signature: {d})\n",
                .{@typeName(std.zip.EndLocator64), bytesToNative(u32, &std.zip.end_locator64_sig)},
            );
            if (!(isN1(r.disk_number) and isN1(r.central_directory_disk_number) and isN1(r.record_count_disk) and isN1(r.record_count_total) and isN1(r.central_directory_size) and isN1(r.central_directory_offset))) {
                try stdout.writeAll("  - does not meet specification of zip64\n");
            }
        }

        const signature_base                     = "signature";
        const disk_number_base                   = "this disk number";
        const central_directory_disk_number_base = "central directory starts at disk";
        const record_count_disk_base             = "file count on disk";
        const record_count_total_base            = "file count total";
        const central_directory_size_base        = "central directory size";
        const central_directory_offset_base      = "central directory position";
        const comment_len_base                   = "comment length";

        const max_base_len = @max(signature_base.len, disk_number_base.len, central_directory_disk_number_base.len, record_count_disk_base.len, record_count_total_base.len, central_directory_size_base.len, central_directory_offset_base.len, comment_len_base.len);

        const signature                     = "  " ++ signature_base                     ++ ": " ++ " " ** (max_base_len - signature_base.len);
        const disk_number                   = "  " ++ disk_number_base                   ++ ": " ++ " " ** (max_base_len - disk_number_base.len);
        const central_directory_disk_number = "  " ++ central_directory_disk_number_base ++ ": " ++ " " ** (max_base_len - central_directory_disk_number_base.len);
        const record_count_disk             = "  " ++ record_count_disk_base             ++ ": " ++ " " ** (max_base_len - record_count_disk_base.len);
        const record_count_total            = "  " ++ record_count_total_base            ++ ": " ++ " " ** (max_base_len - record_count_total_base.len);
        const central_directory_size        = "  " ++ central_directory_size_base        ++ ": " ++ " " ** (max_base_len - central_directory_size_base.len);
        const central_directory_offset      = "  " ++ central_directory_offset_base      ++ ": " ++ " " ** (max_base_len - central_directory_offset_base.len);
        const comment_len                   = "  " ++ comment_len_base                   ++ ": " ++ " " ** (max_base_len - comment_len_base.len);

        try stdout.writeAll(signature);
        try stdout.print("0x{X:08}\n", .{bytesToNative(u32, &r.signature)});

        try stdout.writeAll(disk_number);
        if (isN1(r.disk_number)) {
            try stdout.print("-1\n", .{});
        } else {
            try stdout.print("{d}\n", .{r.disk_number});
        }

        try stdout.writeAll(central_directory_disk_number);
        if (isN1(r.central_directory_disk_number)) {
            try stdout.print("-1\n", .{});
        } else {
            try stdout.print("{d}\n", .{r.central_directory_disk_number});
        }

        try stdout.writeAll(record_count_disk);
        if (isN1(r.record_count_disk)) {
            try stdout.print("-1\n", .{});
        } else {
            try stdout.print("{d}\n", .{r.record_count_disk});
        }

        try stdout.writeAll(record_count_total);
        if (isN1(r.record_count_total)) {
            try stdout.print("-1\n", .{});
        } else {
            try stdout.print("{d}\n", .{r.record_count_total});
        }

        try stdout.writeAll(central_directory_size);
        if (isN1(r.central_directory_size)) {
            try stdout.print("-1\n", .{});
        } else {
            try stdout.print("{d}\n", .{r.central_directory_size});
        }

        try stdout.writeAll(central_directory_offset);
        if (isN1(r.central_directory_offset)) {
            try stdout.writeAll("-1\n");
        } else {
            try stdout.print("0x{X:016}\n", .{r.central_directory_offset});
        }

        try stdout.writeAll(comment_len);
        try stdout.print("{d}\n", .{r.comment_len});

        try stdout.writeAll("  comment: ");
        if (r.comment_len == 0) {
            try stdout.writeAll(none);
        } else {
            try stdout.print("\"\"\"\n{s}\n\"\"\"{s}", .{self.comment, if (self.comment.len < r.comment_len) eof else ""});
        }
        try stdout.writeAll("\n");
    }

    const List = std.ArrayList(EndRecordInfo);
    fn deinitList(list: *List) void {
        for (list.items) |self| self.deinit();
        list.deinit(allocator);
    }
};

const EndRecord64Info = struct {
    pos: u64,
    end_record64: std.zip.EndRecord64,
    version_2: ?EndRecord64Version2,
    hash_data: []const u8,

    const record_size_not_included = @sizeOf(@FieldType(std.zip.EndRecord64, "signature")) - @sizeOf(@FieldType(std.zip.EndRecord64, "end_record_size"));
    const version_1_end_record_size = @sizeOf(std.zip.EndRecord64) - record_size_not_included;
    const version_2_end_record_size = @sizeOf(std.zip.EndRecord64) - record_size_not_included + @sizeOf(EndRecord64Version2);

    fn init(pos: u64, data: []const u8, end_reached: bool) !?EndRecord64Info {
        if (data.len < @sizeOf(std.zip.EndRecord64)) return null;
        var end_record64 = std.mem.bytesToValue(std.zip.EndRecord64, data);
        if (!is_le) std.mem.byteSwapAllFields(std.zip.EndRecord64, &end_record64);

        var left_over = data[@sizeOf(std.zip.EndRecord64) ..];
        const version_2 = switch (end_record64.end_record_size) {
            version_1_end_record_size => null,
            version_2_end_record_size => blk: {
                if (left_over.len < @sizeOf(EndRecord64Version2)) {
                    if (end_reached) {
                        break :blk null;
                    } else {
                        return null;
                    }
                } else {
                    var v2 = std.mem.bytesToValue(EndRecord64Version2, left_over);
                    if (!is_le) std.mem.byteSwapAllFields(EndRecord64Version2, &v2);
                    break :blk v2;
                }
            },
            else => null,
        };

        left_over = left_over[@sizeOf(EndRecord64Version2) ..];
        const hash_data = if (version_2) |v2|
            try dupeShort(left_over, v2.hash_len, end_reached) orelse return null
        else &.{};

        return .{
            .pos = pos,
            .end_record64 = end_record64,
            .version_2 = version_2,
            .hash_data = hash_data,
        };
    }

    fn deinit(self: EndRecord64Info) void {
        allocator.free(self.hash_data);
    }

    fn dump(self: EndRecord64Info) !void {
        const r = self.end_record64;
        try stdout.print("\n{s} (0x{X:016})\n", .{@typeName(std.zip.EndRecord), self.pos});

        const signature_base                     = "signature";
        const end_record_size_base               = "remaining " ++ @typeName(std.zip.EndRecord) ++ " size";
        const version_made_by_base               = "zip version made by";
        const version_needed_to_extract_base     = "zip version needed to extract";
        const disk_number_base                   = "this disk number";
        const central_directory_disk_number_base = "central directory starts at disk";
        const record_count_disk_base             = "file count on disk";
        const record_count_total_base            = "file count total";
        const central_directory_size_base        = "central directory size";
        const central_directory_offset_base      = "central directory position";
        const compression_method_base = "compression method";
        const compressed_size_base    = "compressed size";
        const uncompressed_size_base  = "uncompressed size";
        const encrypt_methood_base    = "encryption methood";
        const encrypt_key_len_base    = "encryption key length";
        const encrypt_flags_base      = "encryption key usage";
        const hash_method_base        = "hase method";
        const hash_len_base           = "hash length";

        const max_base_len = @max(signature_base.len, end_record_size_base.len, version_made_by_base.len, version_needed_to_extract_base.len, disk_number_base.len, central_directory_disk_number_base.len, record_count_disk_base.len, record_count_total_base.len, central_directory_size_base.len, central_directory_offset_base.len, compression_method_base.len, compressed_size_base.len, uncompressed_size_base.len, encrypt_methood_base.len, encrypt_key_len_base.len, encrypt_flags_base.len, hash_method_base.len, hash_len_base.len);

        const signature                     = "  " ++ signature_base                     ++ ": " ++ " " ** (max_base_len - signature_base.len);
        const end_record_size               = "  " ++ end_record_size_base               ++ ": " ++ " " ** (max_base_len - end_record_size_base.len);
        const version_made_by               = "  " ++ version_made_by_base               ++ ": " ++ " " ** (max_base_len - version_made_by_base.len);
        const version_needed_to_extract     = "  " ++ version_needed_to_extract_base     ++ ": " ++ " " ** (max_base_len - version_needed_to_extract_base.len);
        const disk_number                   = "  " ++ disk_number_base                   ++ ": " ++ " " ** (max_base_len - disk_number_base.len);
        const central_directory_disk_number = "  " ++ central_directory_disk_number_base ++ ": " ++ " " ** (max_base_len - central_directory_disk_number_base.len);
        const record_count_disk             = "  " ++ record_count_disk_base             ++ ": " ++ " " ** (max_base_len - record_count_disk_base.len);
        const record_count_total            = "  " ++ record_count_total_base            ++ ": " ++ " " ** (max_base_len - record_count_total_base.len);
        const central_directory_size        = "  " ++ central_directory_size_base        ++ ": " ++ " " ** (max_base_len - central_directory_size_base.len);
        const central_directory_offset      = "  " ++ central_directory_offset_base      ++ ": " ++ " " ** (max_base_len - central_directory_offset_base.len);
        const compression_method = "  " ++ compression_method_base ++ ": " ++ " " ** (max_base_len - compression_method_base.len);
        const compressed_size    = "  " ++ compressed_size_base    ++ ": " ++ " " ** (max_base_len - compressed_size_base.len);
        const uncompressed_size  = "  " ++ uncompressed_size_base  ++ ": " ++ " " ** (max_base_len - uncompressed_size_base .len);
        const encrypt_methood    = "  " ++ encrypt_methood_base    ++ ": " ++ " " ** (max_base_len - encrypt_methood_base.len);
        const encrypt_key_len    = "  " ++ encrypt_key_len_base    ++ ": " ++ " " ** (max_base_len - encrypt_key_len_base.len);
        const encrypt_flags      = "  " ++ encrypt_flags_base      ++ ": " ++ " " ** (max_base_len - encrypt_flags_base.len);
        const hash_method        = "  " ++ hash_method_base        ++ ": " ++ " " ** (max_base_len - hash_method_base.len);
        const hash_len           = "  " ++ hash_len_base           ++ ": " ++ " " ** (max_base_len - hash_len_base.len);


        if (self.version_2 == null) {
            switch (self.end_record64.end_record_size) {
                version_1_end_record_size => {},
                version_2_end_record_size => {
                    try stdout.writeAll("  - missing version 2 data\n");
                },
                else => {
                    const str = std.fmt.comptimePrint("  - invalid \"{s}\", expect {d} (version 1) or {d} (version 2)\n", .{end_record_size, version_1_end_record_size, version_2_end_record_size});
                    try stdout.writeAll(str);
                }
            }
        }

        try stdout.writeAll(signature);
        try stdout.print("0x{X:08}\n", .{bytesToNative(u32, &r.signature)});

        try stdout.writeAll(end_record_size);
        try stdout.print("{d}\n", .{r.end_record_size});

        try stdout.writeAll(version_made_by);
        try stdout.print("{d}.{d}\n", .{r.version_made_by / 10, r.version_made_by % 10});

        try stdout.writeAll(version_needed_to_extract);
        try stdout.print("{d}.{d}\n", .{r.version_needed_to_extract / 10, r.version_needed_to_extract % 10});

        try stdout.writeAll(disk_number);
        try stdout.print("{d}\n", .{r.disk_number});

        try stdout.writeAll(central_directory_disk_number);
        try stdout.print("{d}\n", .{r.central_directory_disk_number});

        try stdout.writeAll(record_count_disk);
        try stdout.print("{d}\n", .{r.record_count_disk});

        try stdout.writeAll(record_count_total);
        try stdout.print("{d}\n", .{r.record_count_total});

        try stdout.writeAll(central_directory_size);
        try stdout.print("{d}\n", .{r.central_directory_size});

        try stdout.writeAll(central_directory_offset);
        try stdout.print("0x{X:016}", .{r.central_directory_offset});
        try stdout.writeAll("\n");

        if (self.version_2) |v2| {
            try stdout.writeAll(compression_method);
            switch (v2.compression_method) {
                _ => try stdout.writeAll(unknown),
                else => try stdout.print("{s}", .{@tagName(v2.compression_method)}),
            }
            try stdout.print(" ({d})\n", .{@intFromEnum(v2.compression_method)});

            try stdout.writeAll(compressed_size);
            try stdout.print("{d}\n", .{v2.compressed_size});

            try stdout.writeAll(uncompressed_size);
            try stdout.print("{d}\n", .{v2.uncompressed_size});

            try stdout.writeAll(encrypt_methood);
            switch (v2.encrypt_methood) {
                _ => try stdout.writeAll(unknown),
                else => try stdout.print("{s}", .{@tagName(v2.encrypt_methood)}),
            }
            try stdout.print(" (0x{X:04})\n", .{@intFromEnum(v2.encrypt_methood)});

            try stdout.writeAll(encrypt_key_len);
            switch (v2.encrypt_key_len) {
                _ => try stdout.writeAll(unknown),
                else => try stdout.print("{s}", .{@tagName(v2.encrypt_key_len)}),
            }
            try stdout.print(" ({d})\n", .{@intFromEnum(v2.encrypt_key_len)});

            try stdout.writeAll(encrypt_flags);
            if (!try printFlags(v2.encrypt_flags)) try stdout.writeAll(none);
            try stdout.print(" (0x{X:04})\n", .{@as(u16, @bitCast(v2.encrypt_flags))});

            try stdout.writeAll(hash_method);
            switch (v2.hash_method) {
                _ => try stdout.writeAll(unknown),
                else => try stdout.print("{s}", .{@tagName(v2.hash_method)}),
            }
            try stdout.print(" (0x{X:04})\n", .{@intFromEnum(v2.hash_method)});

            try stdout.writeAll(hash_len);
            try stdout.print("{d}\n", .{v2.hash_len});

            try stdout.writeAll("hash: ");
            for (self.hash_data) |b| try stdout.print("{X:02}", .{b});
            if (self.hash_data.len < v2.hash_len) try stdout.writeAll(eof);
            try stdout.writeAll("\n");
        }
    }

    const List = std.ArrayList(EndRecord64Info);
    fn deinitList(list: *List) void {
        for (list.items) |self| self.deinit();
        list.deinit(allocator);
    }
};

const EndLocator64Info = struct {
    pos: u64,
    end_locator64: std.zip.EndLocator64,

    fn init(pos: u64, data: []const u8, end_reached: bool) !?EndLocator64Info {
        if (data.len < @sizeOf(std.zip.EndLocator64)) return null;
        var end_locator64 = std.mem.bytesToValue(std.zip.EndLocator64, data);
        if (!is_le) std.mem.byteSwapAllFields(std.zip.EndLocator64, &end_locator64);

        _ = end_reached;
        return .{ .pos = pos, .end_locator64 = end_locator64 };
    }

    fn deinit(self: EndLocator64Info) void {
        _ = self;
    }

    fn dump(self: EndLocator64Info) !void {
        const l = self.end_locator64;
        try stdout.print("\n{s} (0x{X:016})\n", .{@typeName(std.zip.EndRecord), self.pos});

        const signature_base          = "signature";
        const zip64_disk_count_base   = "zip64 end of central directory starts at disk";
        const record_file_offset_base = "offset to " ++ @typeName(std.zip.EndRecord64);
        const total_disk_count_base   = "total disk count";

        const max_base_len = @max(signature_base.len, zip64_disk_count_base.len, record_file_offset_base.len, total_disk_count_base.len);

        const signature          = "  " ++ signature_base          ++ ": " ++ " " ** (max_base_len - signature_base.len);
        const zip64_disk_count   = "  " ++ zip64_disk_count_base   ++ ": " ++ " " ** (max_base_len - zip64_disk_count_base.len);
        const record_file_offset = "  " ++ record_file_offset_base ++ ": " ++ " " ** (max_base_len - record_file_offset_base.len);
        const total_disk_count   = "  " ++ total_disk_count_base   ++ ": " ++ " " ** (max_base_len - total_disk_count_base.len);

        try stdout.writeAll(signature);
        try stdout.print("0x{X:08}\n", .{bytesToNative(u32, &l.signature)});

        try stdout.writeAll(zip64_disk_count);
        try stdout.print("{d}\n", .{l.zip64_disk_count});

        try stdout.writeAll(record_file_offset);
        var record_file_offset_abs_buf = std.mem.zeroes([18]u8);
        const record_file_offset_abs = if (self.pos >= l.record_file_offset)
            std.fmt.bufPrint(&record_file_offset_abs_buf, "0x{X:016}", .{self.pos - l.record_file_offset}) catch unreachable
        else invalid_abs_pos;
        try stdout.print("{d} (abs: {s})\n", .{l.record_file_offset, record_file_offset_abs});

        try stdout.writeAll(total_disk_count);
        try stdout.print("{d}\n", .{l.total_disk_count});

        try stdout.print("  zip64 central directory count on disk: {d}\n", .{l.zip64_disk_count});
    }

    const List = std.ArrayList(EndLocator64Info);
    fn deinitList(list: *List) void {
        for (list.items) |self| self.deinit();
        list.deinit(allocator);
    }
};

const Finder = struct {
    cd_header_infos: CentralDirectoryFileHeaderInfo.List,
    local_header_infos: LocalFileHeaderInfo.List,
    end_record_infos: EndRecordInfo.List,
    end_record64_infos: EndRecord64Info.List,
    end_locator64_infos: EndLocator64Info.List,

    fn deinit(self: *Finder) void {
        CentralDirectoryFileHeaderInfo.deinitList(&self.cd_header_infos);
        LocalFileHeaderInfo.deinitList(&self.local_header_infos);
        EndRecordInfo.deinitList(&self.end_record_infos);
        EndRecord64Info.deinitList(&self.end_record64_infos);
        EndLocator64Info.deinitList(&self.end_locator64_infos);
    }

    const all_signature_begin = "PK";
    const SignatrueEnd = enum(u16) {
        central_file_header = 0x0201,
        local_file_header = 0x0403,
        data_descriptor = 0x0807,
        end_record = 0x0605,
        end_record64 = 0x0606,
        end_locator64 = 0x0706,
        _,
    };

    fn find(file: std.fs.File) !Finder {
        var reader = file.reader(&.{});
        const r = &reader.interface;
        var end_reached = false;

        const buf = try allocator.alloc(u8, 1024 * 1024);
        defer allocator.free(buf);
        var buf_begin: u64 = 0;

        var cd_header_infos: CentralDirectoryFileHeaderInfo.List = .empty;
        errdefer CentralDirectoryFileHeaderInfo.deinitList(&cd_header_infos);
        var incomplete_cd_header: ?usize = null;

        var local_header_infos: LocalFileHeaderInfo.List = .empty;
        errdefer LocalFileHeaderInfo.deinitList(&local_header_infos);
        var incomplete_local_header: ?usize = null;

        var end_record_infos: EndRecordInfo.List = .empty;
        errdefer EndRecordInfo.deinitList(&end_record_infos);
        var incomplete_end_record: ?usize = null;

        var end_record64_infos: EndRecord64Info.List = .empty;
        errdefer EndRecord64Info.deinitList(&end_record64_infos);
        var incomplete_end_record64: ?usize = null;

        var end_locator64_infos: EndLocator64Info.List = .empty;
        errdefer EndLocator64Info.deinitList(&end_locator64_infos);
        var incomplete_end_locator64: ?usize = null;

        var remain_len: usize = 0;
        while (true) {
            incomplete_cd_header = null;
            incomplete_end_record = null;
            incomplete_end_record64 = null;
            incomplete_end_locator64 = null;

            const read_len = try r.readSliceShort(buf[remain_len ..]);
            const available = read_len + remain_len;
            end_reached = available < buf.len;

            var searched: usize = 0;
            while (std.mem.indexOf(u8, buf[searched .. available], all_signature_begin)) |sig_begin_idx_rel| {
                const sig_begin_idx = searched + sig_begin_idx_rel;
                if (sig_begin_idx > available - 4) break;
                searched = sig_begin_idx + 4;

                const data = buf[sig_begin_idx .. available];
                const pos = buf_begin + sig_begin_idx;

                const sig_end = bytesToNative(SignatrueEnd, buf[sig_begin_idx + 2 .. sig_begin_idx + 4]);
                switch (sig_end) {
                    _ => {},
                    else => std.log.info("signature `{s}` was found at 0x{X:016}", .{@tagName(sig_end), pos}),
                }

                switch (sig_end) {
                    _ => searched -= 2,

                    .central_file_header => {
                        if (try CentralDirectoryFileHeaderInfo.init(pos, data, end_reached)) |cd_header_info| {
                            errdefer cd_header_info.deinit();
                            try cd_header_infos.append(allocator, cd_header_info);
                        } else {
                            incomplete_cd_header = sig_begin_idx;
                        }
                    },

                    .local_file_header => {
                        if (try LocalFileHeaderInfo.init(pos, data, end_reached)) |local_header_info| {
                            errdefer local_header_info.deinit();
                            try local_header_infos.append(allocator, local_header_info);
                        } else {
                            incomplete_local_header = sig_begin_idx;
                        }
                    },

                    .data_descriptor => {}, // the exact format of data descriptor is dependent on its associate local file header

                    .end_record => {
                        if (try EndRecordInfo.init(pos, data, end_reached)) |end_record_info| {
                            errdefer end_record_info.deinit();
                            try end_record_infos.append(allocator, end_record_info);
                        } else {
                            incomplete_end_record = sig_begin_idx;
                        }
                    },

                    .end_record64 => {
                        if (try EndRecord64Info.init(pos, data, end_reached)) |end_record64_info| {
                            errdefer end_record64_info.deinit();
                            try end_record64_infos.append(allocator, end_record64_info);
                        } else {
                            incomplete_end_record64 = sig_begin_idx;
                        }
                    },

                    .end_locator64 => {
                        if (try EndLocator64Info.init(pos, data, end_reached)) |end_locator64_info| {
                            errdefer end_locator64_info.deinit();
                            try end_locator64_infos.append(allocator, end_locator64_info);
                        } else {
                            incomplete_end_locator64 = sig_begin_idx;
                        }
                    },
                }
            }

            if (end_reached) break;
            const keep_for_cd_header  = buf.len - (incomplete_cd_header orelse buf.len);
            const keep_for_local_header  = buf.len - (incomplete_local_header orelse buf.len);
            const keep_for_end_record    = buf.len - (incomplete_end_record orelse buf.len);
            const keep_for_end_record64  = buf.len - (incomplete_end_record64 orelse buf.len);
            const keep_for_end_locator64 = buf.len - (incomplete_end_locator64 orelse buf.len);
            remain_len = @max(3, keep_for_cd_header, keep_for_local_header, keep_for_end_record, keep_for_end_record64, keep_for_end_locator64);
            std.debug.assert(2 * remain_len < buf.len);
            @memcpy(buf[0 .. remain_len], buf[buf.len - remain_len ..]);
            buf_begin += buf.len - remain_len;
        }

        return .{
            .cd_header_infos = cd_header_infos,
            .local_header_infos = local_header_infos,
            .end_record_infos = end_record_infos,
            .end_record64_infos = end_record64_infos,
            .end_locator64_infos = end_locator64_infos,
        };
    }
};


fn bytesToNative(comptime T: type, bytes: anytype) T {
    return std.mem.littleToNative(T, std.mem.bytesToValue(T, bytes));
}

fn isN1(x: anytype) bool {
    return x +% 1 == 0;
}

fn dupeShort(data: []const u8, len: usize, end_reached: bool) !?[]const u8 {
    if (data.len < len) {
        if (end_reached) {
            return try allocator.dupe(u8, data);
        } else return null;
    }
    return try allocator.dupe(u8, data[0 .. len]);
}

fn printFlags(flags: anytype) !bool {
    var is_first = true;
    inline for (@typeInfo(@TypeOf(flags)).@"struct".fields) |field| {
        if (comptime field.name[0] != '_') {
            if (@field(flags, field.name)) {
                try stdout.print("{s}{s}", .{if (is_first) "" else " | ", field.name});
                is_first = false;
            }
        }
    }
    return !is_first;
}

fn printBytes(bytes: []const u8) !void {
    try stdout.writeAll("[");
    var is_first = true;
    for (bytes) |b| {
        try stdout.print("{s}{X:02}", .{if (is_first) "" else " ", b});
        is_first = false;
    }
    try stdout.writeAll("]");
}

fn printMsDosTime(time: u16, date: u16) !void {
    // TODO:
    try stdout.print("0x{X:04}:0x{X:04}", .{date, time});
}

fn printExtraFields(extra: []const u8, len: usize) !void {
    // TODO:
    try printBytes(extra);
    _ = len;
}
