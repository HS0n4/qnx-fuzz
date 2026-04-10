import sys
import os
from qiling import Qiling
from qiling.const import QL_VERBOSE, QL_OS, QL_ARCH
from qiling.extensions import afl

TARGET_FUNCTIONS = {
    "vionet_thread_tap": 0x3a90,
    "qvm_vdevpeer_init": 0x4320,
    "qvm_vdevpeer_pre_send": 0x44e0,
    "qvm_vdevpeer_sendv": 0x46f0,
    "virtq_avail_get": 0x47b0,
    "virtq_used_put_notify": 0x47f0
}

def setup_and_fuzz(target_name, input_file):
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    target_lib = os.path.join(BASE_DIR, "usr", "lib", "vdev-virtio-net.so")

    # Khởi tạo Qiling
    ql = Qiling([target_lib], BASE_DIR,
                ostype=QL_OS.QNX,
                archtype=QL_ARCH.X8664,
                verbose=QL_VERBOSE.OFF,
                console=False)

    lib_base = 0
    for image in ql.loader.images:
        if "vdev-virtio-net.so" in image.path:
            lib_base = image.base
            break

    if lib_base == 0:
        print("[-] Lỗi: Không tìm thấy thư viện trong memory map!")
        sys.exit(1)

    target_func_addr = lib_base + TARGET_FUNCTIONS[target_name]
    # Điểm kết thúc giả định (cần điều chỉnh nếu hàm dài hơn hoặc có RET)
    target_func_end  = target_func_addr + 0x400 

    # -----------------------------------------------------------------
    # HOOK BYPASS MUTEX (Quan trọng để không bị treo)
    # -----------------------------------------------------------------
    def hook_bypass_lock(ql: Qiling):
        ql.arch.regs.rax = 0 # Trả về thành công (0)
        # Bỏ qua lời gọi hàm bằng cách pop RIP từ stack (giả lập RET) hoặc nhảy qua
        return

    # Địa chỉ pthread_mutex_lock@plt là 0x20a0
    ql.hook_address(hook_bypass_lock, lib_base + 0x20a0)

    # -----------------------------------------------------------------
    # INPUT CALLBACK - GIẢ LẬP STRUCT VDEV
    # -----------------------------------------------------------------
    def place_input_callback(ql: Qiling, feed, round_num, *args, **kwargs) -> bool:
        data = feed if isinstance(feed, bytes) else open(feed, 'rb').read()

        # 1. Định nghĩa các phân vùng bộ nhớ
    struct_vdev_addr   = 0x30000000  # RDI
    inner_struct_addr  = 0x40000000  # RCX
    array_addr         = 0x50000000  # Mảng chứa dữ liệu (RSI)
    packet_buffer_addr = 0x20000000  # Data thực tế
    
    for addr in [struct_vdev_addr, inner_struct_addr, array_addr, packet_buffer_addr]:
        if not ql.mem.is_mapped(addr, 0x10000):
            ql.mem.map(addr, 0x10000)

    # 2. Ghi dữ liệu thật
    ql.mem.write(packet_buffer_addr, data[:0xFFFF])
    
    # 3. Setup RDI (struct_vdev)
    ql.mem.write_ptr(struct_vdev_addr, inner_struct_addr)   # offset 0x0
    ql.mem.write_int(struct_vdev_addr + 0x14, 1, size=4)    # flag / id
    ql.mem.write_int(struct_vdev_addr + 0x18, 0, size=4)    # index = 0
    
    # 4. Setup RCX (inner_struct)
    ql.mem.write_ptr(inner_struct_addr, inner_struct_addr + 0x100) # (%rcx) -> rbx
    # Bẫy 2: 0x8(%rbx) phải trỏ tới một mảng
    ql.mem.write_ptr(inner_struct_addr + 0x108, array_addr) 
    
    # Tại mảng, trỏ phần tử đầu tiên về packet data để tránh crash
    ql.mem.write_ptr(array_addr, packet_buffer_addr)

    # Thiết lập thanh ghi
    ql.arch.regs.rdi = struct_vdev_addr
    ql.arch.regs.rsi = len(data)
    
    # Bẫy 1: Sửa lỗi Stack Alignment cho lệnh movaps
    stack_addr = 0x80000000
    if not ql.mem.is_mapped(stack_addr, 0x10000):
        ql.mem.map(stack_addr, 0x10000)
    # Khởi tạo RSP kết thúc bằng 8 (chuẩn x86_64 ABI sau khi call)
    ql.arch.regs.rsp = stack_addr + 0x7FF8 
    ql.arch.regs.rbp = struct_vdev_addr
    
    return True

    # -----------------------------------------------------------------
    # AFL START & DEBUG
    # -----------------------------------------------------------------
    def start_afl(ql: Qiling):
        # Truyền danh sách các điểm exit để AFL biết khi nào kết thúc 1 tour
        afl.ql_afl_fuzz(ql, input_file, place_input_callback, [target_func_end])

    ql.hook_address(start_afl, target_func_addr)

    # Chạy giả lập
    try:
        ql.emu_start(target_func_addr, target_func_end)
    except Exception as e:
        print(f"[-] Crash detected: {e}")
        os._exit(0)

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(f"Usage: {sys.argv[0]} <function_name> <input_file>")
        sys.exit(1)

    setup_and_fuzz(sys.argv[1], sys.argv[2])