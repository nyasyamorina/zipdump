const builtin = @import("builtin");
const std = @import("std");


const is_le = builtin.cpu.arch.endian() == .little;
const is_debug = builtin.mode == .Debug;
const is_safe = builtin.mode == .Debug or builtin.mode == .ReleaseSafe;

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

    for (finder.end_record_infos.items) |info| try info.dump();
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


const EndRecordInfo = struct {
    pos: u64,
    end_record: std.zip.EndRecord,
    comment: []const u8,

    fn init(pos: u64, data: []const u8, end_reached: bool) !?EndRecordInfo {
        if (data.len < @sizeOf(std.zip.EndRecord)) return null;
        var end_record = std.mem.bytesToValue(std.zip.EndRecord, data);
        if (!is_le) std.mem.byteSwapAllFields(std.zip.EndRecord, &end_record);

        var comment: []u8 = "";
        const left_over = data[@sizeOf(std.zip.EndRecord) ..];
        if (left_over.len < end_record.comment_len) {
            if (end_reached) {
                std.log.warn("expect comment with {d} bytes, but only {d} bytes exist", .{end_record.comment_len, left_over.len});
                const eof_str = "<EOF>";
                comment = try allocator.alloc(u8, left_over.len + eof_str.len);
                @memcpy(comment[0 .. left_over.len], left_over);
                @memcpy(comment[left_over.len ..], eof_str);
            } else return null;
        } else if (end_record.comment_len > 0) {
            comment = try allocator.dupe(u8, left_over[0 .. end_record.comment_len]);
        }

        return .{ .pos = pos, .end_record = end_record, .comment = comment };
    }

    fn deinit(self: EndRecordInfo) void {
        allocator.free(self.comment);
    }

    fn dump(self: EndRecordInfo) !void {
        const r = self.end_record;
        try stdout.print("\n{s} (0x{X:016})\n", .{@typeName(std.zip.EndRecord), self.pos});

        if (isN1(r.disk_number) or isN1(r.central_directory_disk_number) or isN1(r.record_count_disk) or isN1(r.record_count_total) or isN1(r.central_directory_size) or isN1(r.central_directory_offset)) {
            try stdout.print(
                "  - using zip64, looking for `{s}` (signature: {d})\n",
                .{@typeName(std.zip.EndLocator64), bytesToNative(u32, &std.zip.end_locator64_sig)},
            );
            if (!(isN1(r.disk_number) and isN1(r.central_directory_disk_number) and isN1(r.record_count_disk) and isN1(r.record_count_total) and isN1(r.central_directory_size) and isN1(r.central_directory_offset))) {
                try stdout.print("  - does not meet specification of zip64\n", .{});
            }
        }

        try stdout.print("  signature:                        0x{X:08}\n", .{bytesToNative(u32, &self.end_record.signature)});

        try stdout.print("  disk number:                      ", .{});
        if (isN1(r.disk_number)) {
            try stdout.print("-1\n", .{});
        } else {
            try stdout.print("{d}\n", .{r.disk_number});
        }

        try stdout.print("  central directory number on disk: ", .{});
        if (isN1(r.central_directory_disk_number)) {
            try stdout.print("-1\n", .{});
        } else {
            try stdout.print("{d}\n", .{r.central_directory_disk_number});
        }

        try stdout.print("  record count on disk:             ", .{});
        if (isN1(r.record_count_disk)) {
            try stdout.print("-1\n", .{});
        } else {
            try stdout.print("{d}\n", .{r.record_count_disk});
        }

        try stdout.print("  record count total:               ", .{});
        if (isN1(r.record_count_total)) {
            try stdout.print("-1\n", .{});
        } else {
            try stdout.print("{d}\n", .{r.record_count_total});
        }

        try stdout.print("  central directory size:           ", .{});
        if (isN1(r.central_directory_size)) {
            try stdout.print("-1\n", .{});
        } else {
            try stdout.print("{d}\n", .{r.central_directory_size});
        }

        try stdout.print("  central directory offset:         ", .{});
        if (isN1(r.central_directory_offset)) {
            try stdout.print("-1\n", .{});
        } else {
            var buf = std.mem.zeroes([18]u8);
            const central_directory_abs = if (self.pos >= r.central_directory_offset)
                std.fmt.bufPrint(&buf, "0x{X:016}", .{self.pos - r.central_directory_offset}) catch unreachable
            else "<invalid>";

            try stdout.print("{d} (abs: {s})\n", .{r.central_directory_offset, central_directory_abs});
        }

        try stdout.print("  comment length:                   {d}\n", .{r.comment_len});
        try stdout.print(
            \\  comment: """
            \\{s}
            \\  """
            \\
            , .{self.comment},
        );
    }

    const List = std.ArrayList(EndRecordInfo);
    fn deinitList(list: *List) void {
        for (list.items) |self| self.deinit();
        list.deinit(allocator);
    }
};

const Finder = struct {
    end_record_infos: EndRecordInfo.List = .empty,

    fn deinit(self: *Finder) void {
        EndRecordInfo.deinitList(&self.end_record_infos);
    }

    const all_signature_begin = "PK";
    const SignatrueEnd = enum(u16) {
        central_file_header = 0x0201,
        local_file_header = 0x0403,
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

        var end_record_infos: EndRecordInfo.List = .empty;
        errdefer EndRecordInfo.deinitList(&end_record_infos);
        var incomplete_end_record: ?usize = null;

        var remain_len: usize = 0;
        while (true) {
            incomplete_end_record = null;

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
                switch (bytesToNative(SignatrueEnd, buf[sig_begin_idx + 2 .. sig_begin_idx + 4])) {
                    _ => { searched -= 2; },

                    .central_file_header => {},

                    .local_file_header => {},

                    .end_record => {
                        if (try EndRecordInfo.init(pos, data, end_reached)) |end_record| {
                            errdefer end_record.deinit();
                            try end_record_infos.append(allocator, end_record);
                        } else {
                            incomplete_end_record = sig_begin_idx;
                        }
                    },

                    .end_record64 => {},

                    .end_locator64 => {},
                }
            }

            if (end_reached) break;
            const keep_for_end_record = buf.len - (incomplete_end_record orelse buf.len);
            remain_len = @max(3, keep_for_end_record);
            std.debug.assert(2 * remain_len < buf.len);
            @memcpy(buf[0 .. remain_len], buf[buf.len - remain_len ..]);
            buf_begin += buf.len - remain_len;
        }

        return .{
            .end_record_infos = end_record_infos,
        };
    }
};


fn bytesToNative(comptime T: type, bytes: anytype) T {
    return std.mem.littleToNative(T, std.mem.bytesToValue(T, bytes));
}

fn isN1(x: anytype) bool {
    return x +% 1 == 0;
}
