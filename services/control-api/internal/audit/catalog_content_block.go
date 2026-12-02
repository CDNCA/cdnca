package audit

// 内容封禁 (internal/contentblock).
func init() {
	register(
		e("content_block.create", CategoryRule, "新增内容封禁 {resource}{changes}", "added content block {resource}{changes}"),
		e("content_block.import", CategoryRule, "批量导入内容封禁 {resource} 条{changes}", "imported {resource} content blocks{changes}"),
		e("content_block.lift", CategoryRule, "解封内容封禁 {resource}{changes}", "lifted content block {resource}{changes}"),
		e("content_block.delete", CategoryRule, "删除内容封禁 {resource}{changes}", "deleted content block {resource}{changes}"),
	)
}
