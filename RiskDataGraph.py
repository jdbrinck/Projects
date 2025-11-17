import pandas as pd
import matplotlib.pyplot as plt

# Load and Prepare Data
df = pd.read_csv("RiskData2.csv")

# Convert timestamps to datetime
df['First Detected Time'] = pd.to_datetime(df['First Detected Time'])
df['Last Detected Time'] = pd.to_datetime(df['Last Detected Time'])

# Use Last Detected Time as the timeline reference
df['Date'] = pd.to_datetime(df['Last Detected Time'].dt.date)  # normalize

# Make Status lowercase for consistency
df['Status'] = df['Status'].str.lower()

# Add flags for resolved/unresolved
df['unresolved_flag'] = df['Status'].apply(lambda x: 1 if x == 'unresolved' else 0)
df['resolved_flag'] = df['Status'].apply(lambda x: 1 if x == 'resolved' else 0)

# Group by date
daily_flags = df.groupby('Date')[['unresolved_flag', 'resolved_flag']].sum()

# Calculate cumulative unresolved (new unresolved minus resolved)
daily_flags['cumulative_unresolved'] = daily_flags['unresolved_flag'].cumsum() - daily_flags['resolved_flag'].cumsum()
daily_flags['cumulative_resolved'] = daily_flags['resolved_flag'].cumsum()

# -------------------------
# 1. Resolved vs Unresolved Line Chart (Cumulative)
# -------------------------
plt.figure(figsize=(14,6))
plt.plot(daily_flags.index, daily_flags['cumulative_unresolved'], label='Unresolved', color='red')
plt.plot(daily_flags.index, daily_flags['cumulative_resolved'], label='Resolved', color='green')
plt.title("Resolved vs Unresolved Risks Over Time (Cumulative)", fontsize=18)
plt.xlabel("Date")
plt.ylabel("Count")
plt.grid(True, linestyle='--', alpha=0.6)
plt.legend(title="Status")
plt.tight_layout()
plt.show()

# -------------------------
# 2. Severity Trend Charts (Stacked Area)
# -------------------------
severity_daily = df.groupby(["Date", "Risk Severity", "Status"]).size().reset_index(name='Count')

# List of unique severities
severities = severity_daily["Risk Severity"].unique()

for severity in severities:
    subset = severity_daily[severity_daily["Risk Severity"] == severity]
    pivot = subset.pivot(index="Date", columns="Status", values="Count").fillna(0)
    
    # Make sure unresolved/resolved columns exist
    if 'unresolved' not in pivot.columns:
        pivot['unresolved'] = 0
    if 'resolved' not in pivot.columns:
        pivot['resolved'] = 0
    
    # Sort by date and calculate cumulative counts
    pivot = pivot.sort_index()
    pivot['cumulative_unresolved'] = pivot['unresolved'].cumsum() - pivot['resolved'].cumsum()
    pivot['cumulative_resolved'] = pivot['resolved'].cumsum()
    
    # Plot stacked area for unresolved
    plt.figure(figsize=(12,5))
    plt.stackplot(
        pivot.index,
        pivot['cumulative_unresolved'],
        labels=[f'{severity} Unresolved'],
        colors=['red'],
        alpha=0.7
    )
    
    # Overlay resolved as a line
    plt.plot(pivot.index, pivot['cumulative_resolved'], label=f'{severity} Resolved', color='green')
    
    plt.title(f"{severity} Risks Over Time (Cumulative, Stacked Area)", fontsize=16)
    plt.xlabel("Date")
    plt.ylabel("Count")
    plt.legend()
    plt.grid(True, linestyle='--', alpha=0.6)
    plt.tight_layout()
    plt.show()

# -------------------------
# 3. Stacked Area Chart of Total Unresolved Risk Load (by Severity)
# -------------------------
unresolved = df[df["Status"] == "unresolved"]
stack_data = unresolved.groupby(["Date", "Risk Severity"]).size().reset_index(name='Count')
pivot_stack = stack_data.pivot(index="Date", columns="Risk Severity", values="Count").fillna(0)

# Cumulative sum per severity
pivot_stack = pivot_stack.sort_index().cumsum()

plt.figure(figsize=(14,6))
plt.stackplot(pivot_stack.index, pivot_stack.T, labels=pivot_stack.columns)
plt.title("Total Unresolved Risk Load Over Time (by Severity, Cumulative)", fontsize=18)
plt.xlabel("Date")
plt.ylabel("Unresolved Risks")
plt.legend(title="Severity")
plt.grid(True, linestyle='--', alpha=0.4)
plt.tight_layout()
plt.show()

# -------------------------
# 4. Weekly Resolved Volume (Bar Chart)
# -------------------------
resolved = df[df["Status"] == "resolved"]
weekly_resolved = resolved.resample('W', on='Date').size()

plt.figure(figsize=(14,5))
plt.bar(weekly_resolved.index, weekly_resolved.values)
plt.title("Weekly Resolved Risk Volume", fontsize=18)
plt.xlabel("Week")
plt.ylabel("Resolved Risks")
plt.grid(True, linestyle='--', alpha=0.4)
plt.tight_layout()
plt.show()
