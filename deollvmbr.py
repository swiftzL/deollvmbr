import idautils
import idc
import idaapi
import ida_ua
import ida_bytes
import ida_funcs
import ida_kernwin
import ida_auto
from keystone import keystone
 
from unicorn import (
    Uc,
    UC_ARCH_ARM64,
    UC_MODE_LITTLE_ENDIAN,
    UC_PROT_ALL,
    UC_HOOK_CODE,
    UC_HOOK_MEM_INVALID,
    UC_MEM_READ_UNMAPPED,
    UC_MEM_WRITE_UNMAPPED,
    UC_MEM_FETCH_UNMAPPED,
)
from unicorn import arm64_const as a64

 
ks = keystone.Ks(keystone.KS_ARCH_ARM64, keystone.KS_MODE_LITTLE_ENDIAN)
 
def _align_down(value, alignment):
    return value & ~(alignment - 1)

def _align_up(value, alignment):
    return (value + alignment - 1) & ~(alignment - 1)

def emulate_range_with_unicorn(start_ea, end_ea, user_data):

    PAGE = 0x1000
    code_bytes = ida_bytes.get_bytes(start_ea, end_ea - start_ea)
    if code_bytes is None:
        print("[!] 无法从 IDA 读取代码字节: 0x%x - 0x%x" % (start_ea, end_ea))
        return {}

    uc = Uc(UC_ARCH_ARM64, UC_MODE_LITTLE_ENDIAN)
    # Unicorn 要求映射地址按页对齐、大小为页对齐
    code_start = _align_down(start_ea, PAGE)
    code_end = _align_up(end_ea, PAGE)
    code_size = code_end - code_start
    uc.mem_map(code_start, code_size, UC_PROT_ALL)
    # 将真实代码写入其实际起始地址处
    uc.mem_write(start_ea, code_bytes)

    stack_base = 0x70000000
    stack_size = 0x10000
    uc.mem_map(stack_base, stack_size, UC_PROT_ALL)
    sp_init = stack_base + stack_size - 0x100

    uc.reg_write(a64.UC_ARM64_REG_SP, sp_init)
    uc.reg_write(a64.UC_ARM64_REG_PC, start_ea)

    # 非法内存访问钩子：按需映射缺页，避免直接中断
    def _hook_mem_invalid(uc_inner, access, address, size, value, user_data):
        print("[UC] 非法内存访问: access=%d addr=0x%x size=%d value=%d" % (access, address, size, value))
        pc = uc.reg_read(a64.UC_ARM64_REG_PC)
        uc.reg_write(a64.UC_ARM64_REG_PC, pc+4)
        return True
        # base = _align_down(address, PAGE)
        # try:
        #     uc_inner.mem_map(base, PAGE, UC_PROT_ALL)
        #     # 读取/取指时填零，写时允许
        #     return True
        # except Exception as e:
        #     print("[UC] 内存访问异常: access=%d addr=0x%x size=%d err=%s" % (access, address, size, str(e)))
        #     return False
    uc.hook_add(UC_HOOK_CODE, hook_code_skip_b_str_ldr_stp_ret, user_data=user_data)
    uc.hook_add(UC_HOOK_MEM_INVALID, _hook_mem_invalid)
    # 执行
    try:
        uc.emu_start(start_ea, end_ea)
    except Exception as e:
        print("[UC] emu_start 出错: %s" % str(e))

    # 收集寄存器
    result = {
        "PC": uc.reg_read(a64.UC_ARM64_REG_PC),
        "SP": uc.reg_read(a64.UC_ARM64_REG_SP),
    }
    for i in range(31):
        try:
            reg_id = getattr(a64, f"UC_ARM64_REG_X{i}")
            result[f"X{i}"] = uc.reg_read(reg_id)
        except Exception:
            pass
    return result


def hook_code_skip_b_str_ldr_stp_ret(uc, address, size, user_data):
    """
    Unicorn UC_HOOK_CODE 回调：跳过指定助记符的指令。

    规则：当助记符满足以下任一条件时跳过执行（将 PC 前移 size 字节）：
      - 助记符为 'ret'
      - 以 'b' 开头（分支类：b, bl, blr, b.eq 等）
      - 以 'str' 开头
      - 以 'ldr' 开头
      - 以 'stp' 开头
    """
    try:
        mnem = idc.print_insn_mnem(address)
        if not mnem:
            return
        m = mnem.lower()

        print(f"hook_code_skip_b_str_ldr_stp_ret:0x{address:x} {m}")
        # 捕获 CSEL 时保存寄存器快照到 user_data[address]
        if (m == 'csel' or m == 'ldr' or m == 'madd' or m =='br') and user_data is not None:
            try:
                user_data[int(address)] ={
                    "reg":snapshot_arm64_registers(uc),
                    "mnem":mnem
                } 
            except Exception:
                pass

        # 跳过指定助记符的指令 ldr
        if m.startswith('str') or m.startswith('ldr') or m == 'ret' or m.startswith('b') or m =='str' or m == 'stur' or m =='ldur'  or m =='ldr'  or m.startswith('stp') or m == 'tbnz' or m == 'tbz' or m =='cbz' or m == 'ret' or m == 'ldp': 
            pc = uc.reg_read(a64.UC_ARM64_REG_PC)
            uc.reg_write(a64.UC_ARM64_REG_PC, pc + int(size))
    except Exception as e:
        print(f"hook_code_skip_b_str_ldr_stp_ret error:0x{address:x} {e}")

def snapshot_arm64_registers(uc):
    """
    返回当前 Unicorn ARM64 寄存器状态字典：PC、SP、X0..X30（可选包含PSTATE）。
    """
    regs = {}
    try:
        regs["PC"] = uc.reg_read(a64.UC_ARM64_REG_PC)
        regs["SP"] = uc.reg_read(a64.UC_ARM64_REG_SP)
    except Exception:
        regs["PC"] = 0
        regs["SP"] = 0

    for i in range(31):
        try:
            reg_id = getattr(a64, f"UC_ARM64_REG_X{i}")
            regs[f"X{i}"] = uc.reg_read(reg_id)
        except Exception:
            regs[f"X{i}"] = 0

    # 可选：读取 PSTATE（若 Unicorn 支持）
    try:
        regs["PSTATE"] = uc.reg_read(a64.UC_ARM64_REG_PSTATE)
    except Exception:
        pass

    return regs
 
def get_ret_addr(ea):
    while True:
        mnem = idc.ida_ua.ua_mnem(ea)
        if mnem == 'RET':
            break
        ea = idc.next_head(ea)
    return ea

def refresh_code_range(start_ea, end_ea, recreate_func=False):
    """
    刷新 [start_ea, end_ea) 区间的分析与伪代码：
    - 若 recreate_func=True：优先删除并重新创建函数入口（更彻底）
    - 否则仅在区间内删除项目并触发自动分析
    """
    if start_ea is None or end_ea is None or end_ea <= start_ea:
        return

    # 选择是否重建函数
    if recreate_func:
        func = idaapi.get_func(start_ea)
        if func:
            ida_funcs.del_func(func.start_ea)

    # 删除区间内的指令/数据，交给自动分析重建
    ida_bytes.del_items(start_ea, ida_bytes.DELIT_EXPAND, end_ea - start_ea)

    try:
        ida_auto.plan_range(start_ea, end_ea)
    except Exception:
        pass
    ida_auto.auto_wait()

    # 如需重建函数，由 IDA 自行确定边界
    if recreate_func:
        try:
            ida_funcs.add_func(start_ea, idaapi.BADADDR)
        except Exception:
            pass
        ida_auto.auto_wait()

    # 刷新视图
    try:
        idaapi.refresh_idaview_anyway()
    except Exception:
        pass

def refresh_hexrays_range(start_ea, end_ea):
    """
    强制对区间内的函数重新反编译（需要安装 Hex-Rays）。
    """
    try:
        import ida_hexrays
    except Exception:
        return
    try:
        if not ida_hexrays.init_hexrays_plugin():
            return
    except Exception:
        return

    for f_ea in idautils.Functions(start_ea, end_ea):
        try:
            ida_hexrays.decompile(f_ea)  # 触发重新反编译
        except Exception:
            pass

    try:
        idaapi.refresh_idaview_anyway()
    except Exception:
        pass


def get_register(reg_name,reg_dict):
    if reg_name == "WZR":
        return 0
    reg_name = reg_name.replace("W","X")
    return reg_dict[reg_name]
def search_ea(ea,inst_name,stop_mnem,condition=None):
    find_ea = ea
    for i in range(18):
        find_ea = idc.next_head(find_ea)
        if idc.ida_ua.ua_mnem(find_ea) == stop_mnem:
            return None
        if idc.ida_ua.ua_mnem(find_ea) == inst_name and condition(find_ea):
            return find_ea
    find_ea = ea
    for i in range(5):
        find_ea = idc.prev_head(find_ea)
        if idc.ida_ua.ua_mnem(find_ea) == stop_mnem:
            return None
        if idc.ida_ua.ua_mnem(find_ea) == inst_name and condition(find_ea):
            return find_ea
    return None

def ldr_condition(ea):
    ldr_op = idc.print_operand(ea,1)
    ops = ldr_op.split(",")
    return len(ops) == 3

def patch_addr(ea,asm):
    true_encoding, count = ks.asm(asm)
    idaapi.patch_byte(ea, true_encoding[0])
    idaapi.patch_byte(ea + 1, true_encoding[1])
    idaapi.patch_byte(ea + 2, true_encoding[2])
    idaapi.patch_byte(ea + 3, true_encoding[3])

def patch_csel(csel_ea,reg_dict):
    print(f"0x{csel_ea:x}:{reg_dict[csel_ea]}")
    ldr_ea = search_ea(csel_ea,"LDR","CSEL",ldr_condition)
    if ldr_ea is None :
        print("no LDR:0x%x" % (csel_ea))
        return 
    br_ea = search_ea(ldr_ea,"BR","CSEL",lambda x:True)
    if br_ea is None:
        print("no BR:0x%x" % (csel_ea))
        return 
    madd_ea = search_ea(csel_ea,"MADD","CSEL",lambda x:True)

    print(f"0x{ldr_ea:x}:{reg_dict[ldr_ea]}")


    jump_table_reg_value = 0
    if madd_ea is None:
        jump_table_reg = idc.print_operand(ldr_ea,1).split(",")[0].replace("[","").strip()
        ldr_reg_dict = reg_dict[ldr_ea]["reg"]
        if  jump_table_reg not in ldr_reg_dict:
            print("jump table reg is not find ",jump_table_reg)
            return 
        jump_table_reg_value = ldr_reg_dict[jump_table_reg]
    else:
        jump_table_reg = idc.print_operand(madd_ea,3)
        madd_reg_dict = reg_dict[madd_ea]["reg"]
        jump_table_reg_value = madd_reg_dict[jump_table_reg]
    if jump_table_reg_value == 0:
        print("jump table reg value is 0")
        return
    csel_reg_reg = reg_dict[csel_ea]["reg"]
    print(f"jump_table_reg_value:0x{jump_table_reg_value:x}")
    true_reg_value = (get_register(idc.print_operand(csel_ea,1),csel_reg_reg) << 3) + jump_table_reg_value
    false_reg_val = (get_register(idc.print_operand(csel_ea,2),csel_reg_reg) << 3) + jump_table_reg_value
    condition = idc.print_operand(csel_ea,3).strip()

    print(f"true_reg_value:0x{true_reg_value:x} false_reg_val:0x{false_reg_val:x} condition:{condition:}")
    true_jump_addr = idc.get_qword(true_reg_value & 0xffffffffffffffff)
    false_jump_addr = idc.get_qword(false_reg_val & 0xffffffffffffffff)

    print(f"true_jump_addr:0x{true_jump_addr:x} false_jump_addr:0x{false_jump_addr:x}")

    true_asm = f"b.{condition} #{(true_jump_addr - csel_ea)}"
    false_asm = f"b #{(false_jump_addr - br_ea)}"

    print(f"patch ldr_ea:0x{ldr_ea:x} {true_asm}")
    print(f"patch br_ea:0x{br_ea:x} {false_asm}")
    patch_addr(ldr_ea,true_asm)
    patch_addr(br_ea,false_asm)

def make_code_in_range(start_ea, end_ea):
    if start_ea == idc.BADADDR or end_ea == idc.BADADDR or start_ea >= end_ea:
        print("make_code_in_range error: 无效的地址范围。")
        return False

    
    idc.del_items(start_ea, idc.DELIT_SIMPLE, end_ea - start_ea)
    ea = start_ea
    while ea < end_ea:
        insn_size = idc.create_insn(ea)
        if insn_size == 0:
            print(f"make_code_in_range warning: 无法在地址 {hex(ea)} 创建指令。跳过 1 个字节...")
            ea += 1
            continue
        ea += insn_size
    return True

def create_func_from_selection(start_ea,end_ea):
    
    if start_ea == idc.BADADDR or end_ea == idc.BADADDR or start_ea >= end_ea:
        print("create_func_from_selection error: 请在 IDA 视图中选中一个有效的地址范围。")
        return False
        
    print(f"create_func_from_selection: {hex(start_ea)} - {hex(end_ea)}")
    
    if idc.add_func(start_ea, end_ea) == 1:
        print("create_func_from_selection ok")
        print(f"create_func_from_selection: {idc.get_func_name(start_ea)}")
        return True
    else:
        return False
def patch_br_immmide(ea):
    tmp_ea = ea
    jump_addr = 0
    jump_reg  = idc.print_operand(ea,0)
    for i in range(15):
        tmp_ea = idc.next_head(tmp_ea)
        if idc.ida_ua.ua_mnem(tmp_ea) == "MADD":
            return
        if idc.ida_ua.ua_mnem(tmp_ea) == "CSEL":
            return
        if idc.ida_ua.ua_mnem(tmp_ea) == "LDR" and idc.print_operand(tmp_ea,0) == jump_reg:
            idaapi.o_imm
            jump_addr = idc.get_qword(idc.print_operand(tmp_ea,1) & 0xffffffffffffffff)
            break
    patch_addr(ea,asm)

def patch_br(ea_start,ea_end):
    reg_dict = {}
    emulate_range_with_unicorn(ea_start, ea_end, reg_dict)
    print("start emu:0x%x end:0x%x" %(ea_start, ea_end))
    for k,v in reg_dict.items():
        print(f"0x{k:x}:{v}")
        if v["mnem"] == "CSEL":
            print("start patch==============")
            patch_csel(k,reg_dict)
            print("patch end==============")
        if v["mnem"] == "BR":
            pass
            # patch_br_immmide(k,reg_dict)
    make_code_in_range(ea_start, ea_end)
    create_func_from_selection(ea_start, ea_end + 4)
def main():
    ea = idc.get_screen_ea()
    func = idaapi.get_func(ea)
    start_ea = func.start_ea
    end_ea = get_ret_addr(start_ea)
    patch_br(start_ea,end_ea)

    
# --------------------
# 右键菜单：调用 main()
# --------------------

ACTION_NAME = "clear_ollvm_br"
ACTION_LABEL = "Run br_ida.main()"
ACTION_NAME_MANUAL = "manual_patch"
ACTION_LABEL_MANUAL = "manual_patch"
_ui_hooks = None


class _RunMainHandler(ida_kernwin.action_handler_t):
    def __init__(self):
        ida_kernwin.action_handler_t.__init__(self)

    def activate(self, ctx):
        try:
            main()
        except Exception as e:
            print(f"main() error: {e}")
        return 1

    def update(self, ctx):
        return ida_kernwin.AST_ENABLE_ALWAYS


class _PopupHooks(ida_kernwin.UI_Hooks):
    def finish_populating_widget_popup(self, widget, popup_handle):
        try:
            ida_kernwin.attach_action_to_popup(widget, popup_handle, ACTION_NAME, None)
            ida_kernwin.attach_action_to_popup(widget, popup_handle, ACTION_NAME_MANUAL, None)
        except Exception:
            pass


def setup_context_menu_action():
    global _ui_hooks
    try:
        ida_kernwin.unregister_action(ACTION_NAME)
    except Exception:
        pass
    try:
        ida_kernwin.unregister_action(ACTION_NAME_MANUAL)
    except Exception:
        pass

    ah = _RunMainHandler()
    desc = ida_kernwin.action_desc_t(
        ACTION_NAME,
        ACTION_LABEL,
        ah,
        "",
        "Run deollvmbr.main()",
        0,
    )
    try:
        ida_kernwin.register_action(desc)
    except Exception:
        pass

    # 手动patch对话
    class _ManualPatchHandler(ida_kernwin.action_handler_t):
        def __init__(self):
            ida_kernwin.action_handler_t.__init__(self)
        def activate(self, ctx):
            try:
                show_manual_patch_dialog()
            except Exception as e:
                print(f"show_manual_patch_dialog error: {e}")
            return 1
        def update(self, ctx):
            return ida_kernwin.AST_ENABLE_ALWAYS

    mph = _ManualPatchHandler()
    desc2 = ida_kernwin.action_desc_t(
        ACTION_NAME_MANUAL,
        ACTION_LABEL_MANUAL,
        mph,
        "",
        "start_ea/end_ea patch_br",
        0,
    )
    try:
        ida_kernwin.register_action(desc2)
    except Exception:
        pass

    if _ui_hooks is None:
        _ui_hooks = _PopupHooks()
        try:
            _ui_hooks.hook()
            print("setup_context_menu_action ok")
        except Exception as e:
            print(f"setup_context_menu_action error: {e}")


try:
    setup_context_menu_action()
except Exception:
    pass
def show_manual_patch_dialog():
    try:
        ea = idc.get_screen_ea()
        default_end = get_ret_addr(ea)
    except Exception:
        ea = idc.BADADDR
        default_end = idc.BADADDR

    try:
        layout_string = r"""START
        <##start_ea:##START_EA>
        <##end_ea:##END_EA>
        """
        f = ida_kernwin.Form(
            layout_string,
            {
                'START_EA': ida_kernwin.Form.NumericInput(tp=ida_kernwin.Form.FT_ADDR),
                'END_EA': ida_kernwin.Form.NumericInput(tp=ida_kernwin.Form.FT_ADDR),
            })
        f.Compile()
        if ea != idc.BADADDR:
            f.START_EA.value = ea
        if default_end != idc.BADADDR:
            f.END_EA.value = default_end
        ok = f.Execute()
        if ok == 1:
            start = int(f.START_EA.value)
            end = int(f.END_EA.value)
            f.Free()
            patch_br(start, end)
        else:
            f.Free()
    except Exception as e:
        print(f"show_manual_patch_dialog error: {e}")