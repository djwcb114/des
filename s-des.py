import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import time
import threading
import queue


class S_DES:
    def __init__(self):
        # 初始置换表 (IP)
        self.IP = [2, 6, 3, 1, 4, 8, 5, 7]

        # 初始逆置换表 (IP^-1)
        self.IP_inv = [4, 1, 3, 5, 7, 2, 8, 6]

        # 扩展置换表 (E/P)
        self.EP = [4, 1, 2, 3, 2, 3, 4, 1]

        # P盒置换表
        self.P = [2, 4, 3, 1]

        # 置换选择1 (PC-1)
        self.PC1 = [3, 5, 2, 7, 4, 10, 1, 9, 8, 6]

        # 置换选择2 (PC-2)
        self.PC2 = [6, 3, 7, 4, 8, 5, 10, 9]

        # S盒1
        self.S1 = [
            [1, 0, 3, 2],
            [3, 2, 1, 0],
            [0, 2, 1, 3],
            [3, 1, 3, 2]
        ]

        # S盒2（根据备注使用修改后的版本）
        self.S2 = [
            [0, 1, 2, 3],
            [2, 0, 1, 3],
            [3, 0, 1, 0],
            [2, 1, 0, 3]
        ]

    def permute(self, block, table):
        """根据给定的置换表对数据块进行置换"""
        return [block[i - 1] for i in table]

    def left_shift(self, bits, n=1):
        """将位列表向左循环移位n次"""
        return bits[n:] + bits[:n]

    def generate_keys(self, key):
        """生成两个子密钥K1和K2"""
        # 应用PC-1置换
        key_permuted = self.permute(key, self.PC1)

        # 分为左右两部分
        left = key_permuted[:5]
        right = key_permuted[5:]

        # 生成K1
        left_shift1 = self.left_shift(left)
        right_shift1 = self.left_shift(right)
        k1 = self.permute(left_shift1 + right_shift1, self.PC2)

        # 生成K2（左移2位）
        left_shift2 = self.left_shift(left_shift1, 2)
        right_shift2 = self.left_shift(right_shift1, 2)
        k2 = self.permute(left_shift2 + right_shift2, self.PC2)

        return k1, k2

    def f_function(self, right, subkey):
        """轮函数f"""
        # 扩展置换
        expanded = self.permute(right, self.EP)

        # 与子密钥异或
        xor_result = [expanded[i] ^ subkey[i] for i in range(8)]

        # 分为两部分，进入S盒
        left_s = xor_result[:4]
        right_s = xor_result[4:]

        # S1盒替换
        row = left_s[0] * 2 + left_s[3]
        col = left_s[1] * 2 + left_s[2]
        s1_out = self.bin_list(self.S1[row][col], 2)

        # S2盒替换
        row = right_s[0] * 2 + right_s[3]
        col = right_s[1] * 2 + right_s[2]
        s2_out = self.bin_list(self.S2[row][col], 2)

        # P盒置换
        return self.permute(s1_out + s2_out, self.P)

    def encrypt(self, plaintext, key):
        """加密8位明文"""
        # 初始置换
        ip_result = self.permute(plaintext, self.IP)
        left, right = ip_result[:4], ip_result[4:]

        # 生成子密钥
        k1, k2 = self.generate_keys(key)

        # 第一轮
        f_out = self.f_function(right, k1)
        new_left = [left[i] ^ f_out[i] for i in range(4)]
        new_right = right

        # 交换左右部分
        left, right = new_right, new_left

        # 第二轮
        f_out = self.f_function(right, k2)
        new_left = [left[i] ^ f_out[i] for i in range(4)]
        new_right = right

        # 组合并应用最终置换
        pre_output = new_left + new_right
        ciphertext = self.permute(pre_output, self.IP_inv)

        return ciphertext

    def decrypt(self, ciphertext, key):
        """解密8位密文"""
        # 初始置换
        ip_result = self.permute(ciphertext, self.IP)
        left, right = ip_result[:4], ip_result[4:]

        # 生成子密钥（解密时使用相反顺序）
        k1, k2 = self.generate_keys(key)

        # 第一轮（使用K2）
        f_out = self.f_function(right, k2)
        new_left = [left[i] ^ f_out[i] for i in range(4)]
        new_right = right

        # 交换左右部分
        left, right = new_right, new_left

        # 第二轮（使用K1）
        f_out = self.f_function(right, k1)
        new_left = [left[i] ^ f_out[i] for i in range(4)]
        new_right = right

        # 组合并应用最终置换
        pre_output = new_left + new_right
        plaintext = self.permute(pre_output, self.IP_inv)

        return plaintext

    @staticmethod
    def bin_list(n, length):
        """将整数转换为指定长度的二进制列表"""
        return [(n >> i) & 1 for i in reversed(range(length))]

    @staticmethod
    def text_to_bits(text):
        """将ASCII文本转换为比特列表"""
        bits = []
        for char in text:
            # 将每个字符转换为8位二进制
            char_bits = [(ord(char) >> i) & 1 for i in reversed(range(8))]
            bits.extend(char_bits)
        return bits

    @staticmethod
    def bits_to_text(bits):
        """将比特列表转换为ASCII文本"""
        text = ""
        # 确保比特数是8的倍数
        if len(bits) % 8 != 0:
            return ""
        # 每8位转换为一个字符
        for i in range(0, len(bits), 8):
            char_bits = bits[i:i + 8]
            char_code = 0
            for bit in char_bits:
                char_code = (char_code << 1) | bit
            text += chr(char_code)
        return text

    def encrypt_text(self, plaintext, key):
        """加密ASCII文本"""
        # 将文本转换为比特
        bits = self.text_to_bits(plaintext)
        cipher_bits = []

        # 按8位分组加密
        for i in range(0, len(bits), 8):
            block = bits[i:i + 8]
            # 如果最后一组不足8位，填充0
            while len(block) < 8:
                block.append(0)
            encrypted_block = self.encrypt(block, key)
            cipher_bits.extend(encrypted_block)

        # 将加密后的比特转换回文本
        return self.bits_to_text(cipher_bits)

    def decrypt_text(self, ciphertext, key):
        """解密ASCII文本"""
        # 将密文转换为比特
        bits = self.text_to_bits(ciphertext)
        plain_bits = []

        # 按8位分组解密
        for i in range(0, len(bits), 8):
            block = bits[i:i + 8]
            # 如果最后一组不足8位，填充0
            while len(block) < 8:
                block.append(0)
            decrypted_block = self.decrypt(block, key)
            plain_bits.extend(decrypted_block)

        # 将解密后的比特转换回文本
        return self.bits_to_text(plain_bits)

    def brute_force(self, plaintext, ciphertext, max_threads=4, progress_callback=None):
        """
        暴力破解密钥
        返回所有可能的密钥
        progress_callback: 用于更新进度的回调函数
        """
        # 将明文和密文转换为比特
        plain_bits = self.text_to_bits(plaintext)[:8]  # 只取第一个分组
        cipher_bits = self.text_to_bits(ciphertext)[:8]  # 只取第一个分组

        # 确保长度为8位
        while len(plain_bits) < 8:
            plain_bits.append(0)
        while len(cipher_bits) < 8:
            cipher_bits.append(0)

        result_queue = queue.Queue()
        threads = []

        # 密钥范围分割给多个线程
        key_ranges = [(i * (1024 // max_threads), (i + 1) * (1024 // max_threads))
                      for i in range(max_threads)]
        # 处理最后一个区间可能的余数
        key_ranges[-1] = (key_ranges[-1][0], 1024)

        def worker(start, end, thread_id):
            """工作线程函数，搜索指定范围内的密钥"""
            for key_int in range(start, end):
                # 更新进度
                if progress_callback and key_int % 10 == 0:
                    progress = (key_int / 1024) * 100
                    progress_callback(progress)

                # 将整数密钥转换为10位比特列表
                key_bits = self.bin_list(key_int, 10)
                # 尝试加密
                encrypted = self.encrypt(plain_bits, key_bits)
                if encrypted == cipher_bits:
                    result_queue.put(key_bits)

        # 创建并启动线程
        for i, (start, end) in enumerate(key_ranges):
            thread = threading.Thread(target=worker, args=(start, end, i))
            threads.append(thread)
            thread.start()

        # 等待所有线程完成
        for thread in threads:
            thread.join()

        # 确保进度达到100%
        if progress_callback:
            progress_callback(100)

        # 收集结果
        keys = []
        while not result_queue.empty():
            keys.append(result_queue.get())

        return keys


class S_DES_GUI:
    def __init__(self, root):
        self.root = root
        self.root.title("S-DES加密解密程序")
        self.root.geometry("800x600")
        self.root.resizable(True, True)

        # 创建S-DES实例
        self.sdes = S_DES()

        # 设置样式
        self.style = ttk.Style()
        self.style.configure("TLabel", font=("微软雅黑", 10))
        self.style.configure("TButton", font=("微软雅黑", 10))
        self.style.configure("TEntry", font=("微软雅黑", 10))
        self.style.configure("Header.TLabel", font=("微软雅黑", 12, "bold"))

        # 创建主框架
        self.main_frame = ttk.Frame(root, padding="20")
        self.main_frame.pack(fill=tk.BOTH, expand=True)

        # 创建标签页
        self.tab_control = ttk.Notebook(self.main_frame)

        # 基本加密解密标签页
        self.basic_tab = ttk.Frame(self.tab_control)
        self.tab_control.add(self.basic_tab, text="基本加密解密")

        # 文本加密解密标签页
        self.text_tab = ttk.Frame(self.tab_control)
        self.tab_control.add(self.text_tab, text="文本加密解密")

        # 暴力破解标签页
        self.brute_tab = ttk.Frame(self.tab_control)
        self.tab_control.add(self.brute_tab, text="暴力破解")

        self.tab_control.pack(expand=1, fill="both")

        # 初始化各个标签页
        self.init_basic_tab()
        self.init_text_tab()
        self.init_brute_tab()

    def init_basic_tab(self):
        """初始化基本加密解密标签页"""
        # 创建输入区域
        input_frame = ttk.LabelFrame(self.basic_tab, text="输入", padding="10")
        input_frame.pack(fill=tk.X, padx=10, pady=5)

        # 明文输入
        ttk.Label(input_frame, text="8位明文 (0/1):").grid(row=0, column=0, sticky=tk.W, pady=5)
        self.plaintext_entry = ttk.Entry(input_frame, width=10)
        self.plaintext_entry.grid(row=0, column=1, sticky=tk.W, pady=5)
        ttk.Label(input_frame, text="例如: 10101010").grid(row=0, column=2, sticky=tk.W, pady=5)

        # 密钥输入
        ttk.Label(input_frame, text="10位密钥 (0/1):").grid(row=1, column=0, sticky=tk.W, pady=5)
        self.key_entry = ttk.Entry(input_frame, width=12)
        self.key_entry.grid(row=1, column=1, sticky=tk.W, pady=5)
        ttk.Label(input_frame, text="例如: 1010101010").grid(row=1, column=2, sticky=tk.W, pady=5)

        # 密文输入（用于解密）
        ttk.Label(input_frame, text="8位密文 (0/1):").grid(row=2, column=0, sticky=tk.W, pady=5)
        self.ciphertext_entry = ttk.Entry(input_frame, width=10)
        self.ciphertext_entry.grid(row=2, column=1, sticky=tk.W, pady=5)
        ttk.Label(input_frame, text="例如: 11001100").grid(row=2, column=2, sticky=tk.W, pady=5)

        # 按钮区域
        button_frame = ttk.Frame(self.basic_tab, padding="10")
        button_frame.pack(fill=tk.X, padx=10, pady=5)

        self.encrypt_button = ttk.Button(button_frame, text="加密", command=self.basic_encrypt)
        self.encrypt_button.pack(side=tk.LEFT, padx=5)

        self.decrypt_button = ttk.Button(button_frame, text="解密", command=self.basic_decrypt)
        self.decrypt_button.pack(side=tk.LEFT, padx=5)

        self.clear_button = ttk.Button(button_frame, text="清空", command=self.clear_basic)
        self.clear_button.pack(side=tk.LEFT, padx=5)

        # 结果区域
        result_frame = ttk.LabelFrame(self.basic_tab, text="结果", padding="10")
        result_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        self.result_text = scrolledtext.ScrolledText(result_frame, height=10, wrap=tk.WORD)
        self.result_text.pack(fill=tk.BOTH, expand=True)
        self.result_text.config(state=tk.DISABLED)

    def init_text_tab(self):
        """初始化文本加密解密标签页"""
        # 创建输入区域
        input_frame = ttk.LabelFrame(self.text_tab, text="文本输入", padding="10")
        input_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        self.text_input = scrolledtext.ScrolledText(input_frame, wrap=tk.WORD)
        self.text_input.pack(fill=tk.BOTH, expand=True)

        # 密钥输入
        key_frame = ttk.Frame(self.text_tab, padding="10")
        key_frame.pack(fill=tk.X, padx=10, pady=5)

        ttk.Label(key_frame, text="10位密钥 (0/1):").pack(side=tk.LEFT, padx=5)
        self.text_key_entry = ttk.Entry(key_frame, width=12)
        self.text_key_entry.pack(side=tk.LEFT, padx=5)
        ttk.Label(key_frame, text="例如: 1010101010").pack(side=tk.LEFT, padx=5)

        # 按钮区域
        button_frame = ttk.Frame(self.text_tab, padding="10")
        button_frame.pack(fill=tk.X, padx=10, pady=5)

        self.text_encrypt_button = ttk.Button(button_frame, text="加密文本", command=self.text_encrypt)
        self.text_encrypt_button.pack(side=tk.LEFT, padx=5)

        self.text_decrypt_button = ttk.Button(button_frame, text="解密文本", command=self.text_decrypt)
        self.text_decrypt_button.pack(side=tk.LEFT, padx=5)

        self.clear_text_button = ttk.Button(button_frame, text="清空", command=self.clear_text)
        self.clear_text_button.pack(side=tk.LEFT, padx=5)

        # 结果区域
        result_frame = ttk.LabelFrame(self.text_tab, text="结果", padding="10")
        result_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        self.text_result = scrolledtext.ScrolledText(result_frame, wrap=tk.WORD)
        self.text_result.pack(fill=tk.BOTH, expand=True)
        self.text_result.config(state=tk.DISABLED)

    def init_brute_tab(self):
        """初始化暴力破解标签页"""
        # 创建输入区域
        input_frame = ttk.LabelFrame(self.brute_tab, text="明密文对", padding="10")
        input_frame.pack(fill=tk.X, padx=10, pady=5)

        # 明文输入
        ttk.Label(input_frame, text="明文:").grid(row=0, column=0, sticky=tk.W, pady=5)
        self.brute_plain_entry = ttk.Entry(input_frame, width=50)
        self.brute_plain_entry.grid(row=0, column=1, sticky=tk.W, pady=5, columnspan=2)

        # 密文输入
        ttk.Label(input_frame, text="密文:").grid(row=1, column=0, sticky=tk.W, pady=5)
        self.brute_cipher_entry = ttk.Entry(input_frame, width=50)
        self.brute_cipher_entry.grid(row=1, column=1, sticky=tk.W, pady=5, columnspan=2)

        # 线程设置
        ttk.Label(input_frame, text="线程数:").grid(row=2, column=0, sticky=tk.W, pady=5)
        self.thread_var = tk.StringVar(value="4")
        self.thread_spinbox = ttk.Spinbox(input_frame, from_=1, to=16, textvariable=self.thread_var, width=5)
        self.thread_spinbox.grid(row=2, column=1, sticky=tk.W, pady=5)

        # 按钮区域
        button_frame = ttk.Frame(self.brute_tab, padding="10")
        button_frame.pack(fill=tk.X, padx=10, pady=5)

        self.brute_button = ttk.Button(button_frame, text="开始暴力破解", command=self.start_brute_force)
        self.brute_button.pack(side=tk.LEFT, padx=5)

        self.clear_brute_button = ttk.Button(button_frame, text="清空", command=self.clear_brute)
        self.clear_brute_button.pack(side=tk.LEFT, padx=5)

        # 状态区域
        status_frame = ttk.LabelFrame(self.brute_tab, text="状态", padding="10")
        status_frame.pack(fill=tk.X, padx=10, pady=5)

        self.status_var = tk.StringVar(value="就绪")
        ttk.Label(status_frame, textvariable=self.status_var).pack(anchor=tk.W)

        self.progress = ttk.Progressbar(status_frame, orient=tk.HORIZONTAL, length=100, mode='determinate')
        self.progress.pack(fill=tk.X, pady=5)

        # 结果区域
        result_frame = ttk.LabelFrame(self.brute_tab, text="破解结果", padding="10")
        result_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        self.brute_result = scrolledtext.ScrolledText(result_frame, wrap=tk.WORD)
        self.brute_result.pack(fill=tk.BOTH, expand=True)
        self.brute_result.config(state=tk.DISABLED)

    def validate_binary_input(self, text, length):
        """验证二进制输入是否有效"""
        if len(text) != length:
            return False, f"输入长度必须为{length}位"
        for c in text:
            if c not in ['0', '1']:
                return False, "输入必须只包含0和1"
        return True, "输入有效"

    def basic_encrypt(self):
        """基本加密功能"""
        plaintext = self.plaintext_entry.get().strip()
        key = self.key_entry.get().strip()

        # 验证输入
        valid, msg = self.validate_binary_input(plaintext, 8)
        if not valid:
            messagebox.showerror("输入错误", msg)
            return

        valid, msg = self.validate_binary_input(key, 10)
        if not valid:
            messagebox.showerror("输入错误", msg)
            return

        # 转换为比特列表
        plain_bits = [int(c) for c in plaintext]
        key_bits = [int(c) for c in key]

        # 加密
        cipher_bits = self.sdes.encrypt(plain_bits, key_bits)
        ciphertext = ''.join(str(bit) for bit in cipher_bits)

        # 显示结果
        self.result_text.config(state=tk.NORMAL)
        self.result_text.delete(1.0, tk.END)
        self.result_text.insert(tk.END, f"明文: {plaintext}\n")
        self.result_text.insert(tk.END, f"密钥: {key}\n")
        self.result_text.insert(tk.END, f"加密结果: {ciphertext}\n")
        self.result_text.config(state=tk.DISABLED)

        # 将结果填入密文输入框，方便解密测试
        self.ciphertext_entry.delete(0, tk.END)
        self.ciphertext_entry.insert(0, ciphertext)

    def basic_decrypt(self):
        """基本解密功能"""
        ciphertext = self.ciphertext_entry.get().strip()
        key = self.key_entry.get().strip()

        # 验证输入
        valid, msg = self.validate_binary_input(ciphertext, 8)
        if not valid:
            messagebox.showerror("输入错误", msg)
            return

        valid, msg = self.validate_binary_input(key, 10)
        if not valid:
            messagebox.showerror("输入错误", msg)
            return

        # 转换为比特列表
        cipher_bits = [int(c) for c in ciphertext]
        key_bits = [int(c) for c in key]

        # 解密
        plain_bits = self.sdes.decrypt(cipher_bits, key_bits)
        plaintext = ''.join(str(bit) for bit in plain_bits)

        # 显示结果
        self.result_text.config(state=tk.NORMAL)
        self.result_text.delete(1.0, tk.END)
        self.result_text.insert(tk.END, f"密文: {ciphertext}\n")
        self.result_text.insert(tk.END, f"密钥: {key}\n")
        self.result_text.insert(tk.END, f"解密结果: {plaintext}\n")
        self.result_text.config(state=tk.DISABLED)

    def clear_basic(self):
        """清空基本加密解密标签页"""
        self.plaintext_entry.delete(0, tk.END)
        self.key_entry.delete(0, tk.END)
        self.ciphertext_entry.delete(0, tk.END)
        self.result_text.config(state=tk.NORMAL)
        self.result_text.delete(1.0, tk.END)
        self.result_text.config(state=tk.DISABLED)

    def text_encrypt(self):
        """文本加密功能"""
        text = self.text_input.get(1.0, tk.END).strip()
        key = self.text_key_entry.get().strip()

        if not text:
            messagebox.showerror("输入错误", "请输入要加密的文本")
            return

        # 验证密钥
        valid, msg = self.validate_binary_input(key, 10)
        if not valid:
            messagebox.showerror("输入错误", msg)
            return

        # 转换密钥为比特列表
        key_bits = [int(c) for c in key]

        # 加密
        ciphertext = self.sdes.encrypt_text(text, key_bits)

        # 显示结果
        self.text_result.config(state=tk.NORMAL)
        self.text_result.delete(1.0, tk.END)
        self.text_result.insert(tk.END, f"加密结果:\n{ciphertext}\n\n")
        self.text_result.insert(tk.END, "注意：加密后的文本可能包含不可打印字符")
        self.text_result.config(state=tk.DISABLED)

    def text_decrypt(self):
        """文本解密功能"""
        text = self.text_input.get(1.0, tk.END).strip()
        key = self.text_key_entry.get().strip()

        if not text:
            messagebox.showerror("输入错误", "请输入要解密的文本")
            return

        # 验证密钥
        valid, msg = self.validate_binary_input(key, 10)
        if not valid:
            messagebox.showerror("输入错误", msg)
            return

        # 转换密钥为比特列表
        key_bits = [int(c) for c in key]

        # 解密
        plaintext = self.sdes.decrypt_text(text, key_bits)

        # 显示结果
        self.text_result.config(state=tk.NORMAL)
        self.text_result.delete(1.0, tk.END)
        self.text_result.insert(tk.END, f"解密结果:\n{plaintext}")
        self.text_result.config(state=tk.DISABLED)

    def clear_text(self):
        """清空文本加密解密标签页"""
        self.text_input.delete(1.0, tk.END)
        self.text_key_entry.delete(0, tk.END)
        self.text_result.config(state=tk.NORMAL)
        self.text_result.delete(1.0, tk.END)
        self.text_result.config(state=tk.DISABLED)

    def update_progress(self, value):
        """更新进度条"""
        self.progress["value"] = value
        self.root.update_idletasks()

    def start_brute_force(self):
        """开始暴力破解"""
        plaintext = self.brute_plain_entry.get().strip()
        ciphertext = self.brute_cipher_entry.get().strip()

        if not plaintext or not ciphertext:
            messagebox.showerror("输入错误", "请输入明文和密文")
            return

        try:
            max_threads = int(self.thread_var.get())
            if max_threads < 1 or max_threads > 16:
                raise ValueError
        except ValueError:
            messagebox.showerror("输入错误", "线程数必须为1到16之间的整数")
            return

        # 更新状态
        self.status_var.set("正在破解中...")
        self.progress["value"] = 0
        self.root.update()

        # 记录开始时间
        start_time = time.time()

        # 在新线程中执行破解，避免界面冻结
        def brute_force_thread():
            keys = self.sdes.brute_force(
                plaintext,
                ciphertext,
                max_threads,
                progress_callback=self.update_progress
            )

            # 计算耗时
            end_time = time.time()
            elapsed = end_time - start_time

            # 更新结果
            self.root.after(0, self.update_brute_result, keys, elapsed)

        threading.Thread(target=brute_force_thread, daemon=True).start()

    def update_brute_result(self, keys, elapsed):
        """更新暴力破解结果"""
        self.status_var.set("破解完成")
        self.progress["value"] = 100

        self.brute_result.config(state=tk.NORMAL)
        self.brute_result.delete(1.0, tk.END)

        self.brute_result.insert(tk.END, f"破解耗时: {elapsed:.4f}秒\n\n")

        if len(keys) == 0:
            self.brute_result.insert(tk.END, "未找到匹配的密钥")
        else:
            self.brute_result.insert(tk.END, f"找到{len(keys)}个匹配的密钥:\n")
            for i, key_bits in enumerate(keys, 1):
                key_str = ''.join(str(bit) for bit in key_bits)
                self.brute_result.insert(tk.END, f"密钥{i}: {key_str}\n")

            # 第5关问题分析
            if len(keys) > 1:
                self.brute_result.insert(tk.END,
                                         "\n分析: 存在多个密钥可以将明文加密为相同密文，说明S-DES存在密钥碰撞现象。")
            else:
                self.brute_result.insert(tk.END, "\n分析: 只找到一个匹配的密钥。")

            self.brute_result.insert(tk.END,
                                     "\n对于S-DES算法，由于明文空间(2^8)小于密钥空间(2^10)，理论上必然存在不同密钥加密相同明文得到相同密文的情况。")

        self.brute_result.config(state=tk.DISABLED)

    def clear_brute(self):
        """清空暴力破解标签页"""
        self.brute_plain_entry.delete(0, tk.END)
        self.brute_cipher_entry.delete(0, tk.END)
        self.thread_var.set("4")
        self.status_var.set("就绪")
        self.progress["value"] = 0
        self.brute_result.config(state=tk.NORMAL)
        self.brute_result.delete(1.0, tk.END)
        self.brute_result.config(state=tk.DISABLED)


if __name__ == "__main__":
    root = tk.Tk()
    app = S_DES_GUI(root)
    root.mainloop()
