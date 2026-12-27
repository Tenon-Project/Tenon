import os
import tempfile
from typing import Any

import openpyxl
from openpyxl.styles import Font, Border, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation
from src.util.logger import Log


class ColumnValidate(object):
    """Excel 模板列的数据校验规则定义。"""
    # 必填
    null: bool | None
    # 最小值，select有值时不生效
    min: int | None
    # 最大值，select有值时不生效
    max: int | None
    # 下拉选择
    select: list[str] | None
    # 错误标题
    error_title: str | None
    # 错误信息
    error_msg: str | None

    def __init__(self, null: bool | None = None, min: int | None = None,
                 max: int | None = None, select: list[str] | None = None,
                 error_title: str | None = None, error_msg: str | None = None):
        """初始化列校验规则。

        Args:
            null: 是否允许为空（为 True 表示必填校验）。
            min: 最小值或最小长度（``select`` 有值时不生效）。
            max: 最大值或最大长度（``select`` 有值时不生效）。
            select: 下拉选项列表。
            error_title: 校验失败弹窗标题。
            error_msg: 校验失败提示信息。
        """
        self.null = null
        self.min = min
        self.max = max
        self.select = select
        self.error_title = error_title
        self.error_msg = error_msg

    def __str__(self):
        """返回校验规则的可读字符串表示。

        Returns:
            格式化后的规则描述字符串。
        """
        return (f"ColumnValidate(min={self.min}, max={self.max}, "
                f"select={self.select}, error_title={self.error_title}, "
                f"error_msg={self.error_msg})")


class ExcelColumn(object):
    """表格列"""
    # 列名
    column_name: str
    # 列数据类型
    col_type: str
    # 模板长度，输出模板文件时使用
    template_length: int
    # 默认值，表格中的默认值，为None不插入默认值
    default: Any
    # 校验规则
    validate: ColumnValidate | None

    def __init__(self, column_name: str, col_type: str = 'str', template_length: int = 20, default: Any = '',
                 validate: ColumnValidate | None = None):
        """初始化表格列定义。

        Args:
            column_name: 列标题名称。
            col_type: 列数据类型（``str``/``int``/``float``/``bool``/``select``）。
            template_length: 导出模板的数据行数（不含表头）。
            default: 模板单元格默认值。
            validate: 可选的列数据校验规则。
        """
        self.column_name = column_name
        self.col_type = col_type
        self.template_length = template_length
        self.default = default
        self.validate = validate

    def __str__(self):
        """返回列定义的可读字符串表示。

        Returns:
            格式化后的列描述字符串。
        """
        return (f"ExcelColumn(column_name='{self.column_name}', col_type='{self.col_type}', "
                f"template_length={self.template_length}, default={self.default}, "
                f"validate={self.validate})")


class ExcelRow(object):
    """表格行，用于存储表格数据信息，不包含表头"""
    # 表格数据
    data: list[Any]
    # 校验错误，对应data列表，当错误时对应的bool为True
    error: list[bool]
    # 校验错误提示信息
    error_message: list[str | None]

    def __init__(self, data: list = None, error: list[bool] = None, error_msg: list[str | None] = None):
        """初始化表格行对象。

        Args:
            data: 各列单元格值列表。
            error: 与 ``data`` 对应的校验失败标志列表。
            error_msg: 与 ``data`` 对应的错误提示信息列表。
        """
        self.data = data if data is not None else []
        self.error = error if error is not None else []
        self.error_message = error_msg

    def __str__(self):
        """返回表格行数据及错误的可读字符串表示。

        Returns:
            格式化后的行描述字符串。
        """
        return f"ExcelRow(\ndata={self.data}, \nerror={self.error}, \nerror_message={self.error_message}\n)"


class ExcelTable(object):
    """表格"""
    # 列
    cols: list[ExcelColumn]
    # 行
    rows: list[ExcelRow]

    def __init__(self, cols: list = None, rows: list = None):
        """初始化表格对象。

        Args:
            cols: 列定义对象列表。
            rows: 行数据对象列表。
        """
        self.cols = cols if cols is not None else []
        self.rows = rows if rows is not None else []

    def __str__(self):
        """返回表格列与行的可读字符串表示。

        Returns:
            格式化后的表格描述字符串。
        """
        cols_str = ', \n'.join(str(col) for col in self.cols)
        rows_str = ', \n'.join(str(row) for row in self.rows)
        return f"ExcelTable(\ncols=[{cols_str}], \nrows=[{rows_str}]\n)"


class ExcelUtils(object):
    """用于生成带校验规则的 Excel 模板并读取校验数据的工具类。"""
    tables: dict[str, ExcelTable]
    font = Font(bold=True)
    border = Border(
        left=Side(style='thin'),
        right=Side(style='thin'),
        top=Side(style='thin'),
        bottom=Side(style='thin')
    )

    def __init__(self, tables=None):
        """使用工作表名到 ``ExcelTable`` 的映射初始化工具实例。

        Args:
            tables: 工作表名到表格定义对象的映射字典；为空时初始化为空字典。
        """
        if tables is None:
            tables = {}
        self.tables = tables

    def _create_data_validation(self, data_type: str, rule: ColumnValidate) -> DataValidation:
        """根据列类型与规则构建 openpyxl 数据校验对象。

        Args:
            data_type: 列数据类型标识。
            rule: 数据校验规则对象。

        Returns:
            配置完成的 ``DataValidation`` 实例。
        """
        dv = DataValidation()

        if rule.error_msg:
            dv.error = rule.error_msg
        else:
            dv.error = "数据值校验失败，请检查是否填写无误"
        if rule.error_title:
            dv.error_title = rule.error_title
        else:
            dv.error_title = "数据校验失败"
        dv.showErrorMessage = True

        if rule.min and rule.max:
            dv.formula1 = rule.min
            dv.formula2 = rule.max
            dv.operator = "between"
        else:
            if rule.min:
                dv.formula1 = rule.min
                dv.operator = "greaterThan"
            if rule.max:
                dv.formula1 = rule.max
                dv.operator = "lessThan"

        match data_type:
            case 'str':
                dv.type = "textLength"
                return dv
            case 'int':
                dv.type = "whole"
                return dv
            case 'float':
                dv.type = "decimal"
                return dv
            case 'bool':
                dv.type = "list"
                dv.allow_blank = True
                dv.formula1 = '"True,False"'
                dv.prompt = '请选择一个有效的选项'
                dv.promptTitle = '输入提示'
                return dv
            case 'select':
                dv.type = "list"
                dv.allow_blank = True
                dv.formula1 = f'"{",".join(rule.select)}"'
                dv.prompt = '请选择一个有效的选项'
                dv.promptTitle = '输入提示'
                return dv
            case _:
                Log.warning(f"Unknown data type: {data_type}")

        return dv

    def createExcelTemplate(self, save_path: str, return_wb_obj: bool = False):
        """生成 Excel 模板工作簿并保存到磁盘或直接返回工作簿对象。

        Args:
            save_path: 模板文件输出路径。
            return_wb_obj: 为 True 时不落盘而是直接返回 ``Workbook`` 对象。

        Returns:
            当 ``return_wb_obj`` 为 True 时返回 ``openpyxl.Workbook``，否则返回 ``None``。
        """

        def _handle_table(work_book: openpyxl.Workbook, table_name: str, table_obj: ExcelTable):
            """在工作簿中创建单个工作表并写入表头、边框与数据校验规则。

            Args:
                work_book: 目标 ``openpyxl.Workbook`` 对象。
                table_name: 工作表名称。
                table_obj: 工作表列定义对象。
            """
            work_table = work_book.create_sheet(title=table_name)
            for col_num, column in enumerate(table_obj.cols, start=1):
                cell = work_table.cell(row=1, column=col_num, value=column.col_type)
                cell.value = column.column_name
                cell.font = self.font
                cell.border = self.border
                col_letter = openpyxl.utils.get_column_letter(col_num)

                if column.validate:
                    data_rule = self._create_data_validation(column.col_type, column.validate)
                    work_table.add_data_validation(data_rule)
                    data_rule.add(f"{col_letter}2:{col_letter}{column.template_length + 1}")

                for row in range(2, column.template_length + 1):
                    selected_cell = work_table[f"{col_letter}{row}"]
                    selected_cell.border = self.border
                    if column.default:
                        selected_cell.value = column.default

        wb = openpyxl.Workbook()

        default_sheet = wb.active
        wb.remove(default_sheet)

        for table_name, table in self.tables.items():
            _handle_table(wb, table_name, table)
        if not return_wb_obj:
            wb.save(save_path)
            return
        return wb

    def loadExcel(self, file_path):
        """读取指定 Excel 文件的数据并按列规则完成逐行校验。

        Args:
            file_path: 待读取的 Excel 文件路径。
        """
        wb = openpyxl.load_workbook(file_path)

        for table_name, table_obj in self.tables.items():
            if table_name not in wb.sheetnames:
                Log.error(f"工作表 {table_name} 不存在于文件 {file_path} 中")
                continue

            work_table = wb[table_name]
            rows = []

            for row_num in range(2, work_table.max_row + 1):

                first_col_value = work_table.cell(row=row_num, column=1).value
                if first_col_value is None:
                    break

                data = []
                error = []
                error_msg = []
                for col_num, col_obj in enumerate(table_obj.cols, start=1):
                    cell_value = work_table.cell(row=row_num, column=col_num).value
                    data.append(cell_value)

                    if not col_obj.validate or (not col_obj.validate.null and not cell_value):
                        error_msg.append(None)
                        error.append(False)
                    elif col_obj.validate.null and not cell_value:
                        error_msg.append("必填项未填写")
                        error.append(True)
                    else:
                        if col_obj.col_type == "str":
                            if col_obj.validate.min and len(str(cell_value)) < col_obj.validate.min:
                                Log.error(f"第 {row_num} 行, 列 {col_num} 的字符串长度小于 {col_obj.validate.min}")
                                error_msg.append(f"字符串长度小于 {col_obj.validate.min}")
                                error.append(True)
                            elif col_obj.validate.max and len(str(cell_value)) > col_obj.validate.max:
                                Log.error(f"第 {row_num} 行, 列 {col_num} 的字符串长度大于 {col_obj.validate.max}")
                                error_msg.append(f"字符串长度大于 {col_obj.validate.max}")
                                error.append(True)
                            else:
                                error_msg.append(None)
                                error.append(False)
                        elif col_obj.col_type in ["int", "float"]:
                            try:
                                value = float(cell_value) if col_obj.col_type == "float" else int(cell_value)
                                if col_obj.validate.min and value < col_obj.validate.min:
                                    Log.error(f"第 {row_num} 行, 列 {col_num} 的值小于 {col_obj.validate.min}")
                                    error_msg.append(f"值小于 {col_obj.validate.min}")
                                    error.append(True)
                                elif col_obj.validate.max and value > col_obj.validate.max:
                                    Log.error(f"第 {row_num} 行, 列 {col_num} 的值大于 {col_obj.validate.max}")
                                    error_msg.append(f"值大于 {col_obj.validate.max}")
                                    error.append(True)
                                else:
                                    error_msg.append(None)
                                    error.append(False)
                            except (ValueError, TypeError):
                                Log.error(f"第 {row_num} 行, 列 {col_num} 的值不是有效的数字")
                                error_msg.append(f"值不是有效的数字")
                                error.append(True)
                        elif col_obj.col_type == "bool":
                            if str(cell_value) not in ["True", "False", None]:
                                Log.error(f"第 {row_num} 行, 列 {col_num} 的值不是有效的布尔值")
                                error_msg.append(f"值不是有效的布尔值")
                                error.append(True)
                            else:
                                error_msg.append(None)
                                error.append(False)
                        elif col_obj.col_type == "select":
                            if str(cell_value) not in col_obj.validate.select:
                                Log.error(f"第 {row_num} 行, 列 {col_num} 的值不在有效选项中")
                                error_msg.append(f"值不在有效选项中")
                                error.append(True)
                            else:
                                error_msg.append(None)
                                error.append(False)
                        else:
                            error_msg.append(None)
                            error.append(False)
                rows.append(ExcelRow(data=data, error=error, error_msg=error_msg))
            table_obj.rows = rows
        wb.close()


if __name__ == '__main__':
    number = ColumnValidate(3, 10)
    string_length = ColumnValidate(3, 10)
    cols = [
        ExcelColumn("A1", validate=string_length),
        ExcelColumn("A2", 'int', validate=number),
        ExcelColumn("A3", 'float', validate=number),
        ExcelColumn("A4", 'bool', validate=ColumnValidate()),
        ExcelColumn("A5", 'select', validate=ColumnValidate(select=["测试1", "测试2", "测试3"])),
    ]
    eutils = ExcelUtils({"表1": ExcelTable(cols)})

    eutils.loadExcel("file.xlsx")
    for tab_name, table in eutils.tables.items():
        print(tab_name)
        print(table)
        print("=" * 10)
