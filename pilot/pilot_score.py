import pandas as pd
import matplotlib.pyplot as plt

def advanced_analysis():
    # Load the scored data
    df = pd.read_csv('pilot_scored_results.csv')
    
    print("=" * 60)
    print("ADVANCED PILOT ANALYSIS - DEEP DIVE")
    print("=" * 60)
    
    # 1. Header Adoption Rates (Which headers are most/least common?)
    headers = [
        'Content-Security-Policy', 'Strict-Transport-Security',
        'X-Frame-Options', 'X-Content-Type-Options',
        'Referrer-Policy', 'Permissions-Policy',
        'Cross-Origin-Resource-Policy', 'Cross-Origin-Embedder-Policy',
        'Cross-Origin-Opener-Policy', 'Cache-Control'
    ]
    
    print("\n📊 HEADER ADOPTION RATES (Most → Least Common)")
    print("-" * 60)
    adoption_rates = {}
    for header in headers:
        present_count = (df[header] == 'Present').sum()
        adoption_rate = (present_count / len(df)) * 100
        adoption_rates[header] = adoption_rate
        print(f"{header:40s} {present_count:3d}/89 ({adoption_rate:5.1f}%)")
    
    # 2. Score Distribution Breakdown
    print("\n📈 SCORE DISTRIBUTION BREAKDOWN")
    print("-" * 60)
    score_counts = df['security_score'].value_counts().sort_index()
    for score, count in score_counts.items():
        percentage = (count / len(df)) * 100
        bar = "█" * int(percentage)
        print(f"Score {score:2d}: {count:3d} sites ({percentage:5.1f}%) {bar}")
    
    # 3. Identify the "Score = 5" Pattern
    print("\n🔍 WHAT DO THE 'SCORE = 5' SITES HAVE IN COMMON?")
    print("-" * 60)
    score_5_sites = df[df['security_score'] == 5]
    if len(score_5_sites) > 0:
        print(f"Found {len(score_5_sites)} sites with exactly 5 headers")
        print("\nCommon headers among Score=5 sites:")
        for header in headers:
            present_in_score5 = (score_5_sites[header] == 'Present').sum()
            percentage = (present_in_score5 / len(score_5_sites)) * 100
            if percentage > 70:  # If >70% of score=5 sites have it
                print(f"  ✓ {header:40s} ({percentage:.0f}%)")
    
    # 4. Top Performers Analysis
    print("\n🏆 TOP PERFORMERS (Score ≥ 7)")
    print("-" * 60)
    top_performers = df[df['security_score'] >= 7]
    if len(top_performers) > 0:
        print(f"Found {len(top_performers)} high-security sites")
        print(f"\nScore breakdown:")
        for score in sorted(top_performers['security_score'].unique(), reverse=True):
            count = len(top_performers[top_performers['security_score'] == score])
            print(f"  Score {score}/10: {count} site(s)")
    else:
        print("No sites scored 7 or higher")
    
    # 5. Bottom Performers Analysis
    print("\n⚠️  BOTTOM PERFORMERS (Score = 0)")
    print("-" * 60)
    zero_scores = df[df['security_score'] == 0]
    print(f"Found {len(zero_scores)} sites with ZERO security headers")
    print(f"That's {(len(zero_scores)/len(df))*100:.1f}% of all sites analyzed!")
    
    # 6. Correlation Analysis - Which headers appear together?
    print("\n🔗 HEADER CO-OCCURRENCE PATTERNS")
    print("-" * 60)
    print("(Headers that tend to appear together)")
    
    # Convert Present/Missing to 1/0
    header_binary = df[headers].apply(lambda col: col.map(lambda x: 1 if x == 'Present' else 0))
    
    # Find strong correlations
    corr_matrix = header_binary.corr()
    strong_pairs = []
    for i in range(len(headers)):
        for j in range(i+1, len(headers)):
            corr_value = corr_matrix.iloc[i, j]
            if corr_value > 0.6:  # Strong positive correlation
                strong_pairs.append((headers[i], headers[j], corr_value))
    
    if strong_pairs:
        for h1, h2, corr in sorted(strong_pairs, key=lambda x: x[2], reverse=True)[:5]:  # Top 5
            print(f"  • {h1}")
            print(f"    ↔ {h2}")
            print(f"    Correlation: {corr:.2f}\n")
    else:
        print("  No strong correlations found (threshold: 0.6)")
    
    # 7. GPA Statistics
    print("\n📚 SECURITY GPA STATISTICS")
    print("-" * 60)
    print(f"Mean GPA:   {df['security_gpa'].mean():.1f}%")
    print(f"Median GPA: {df['security_gpa'].median():.1f}%")
    print(f"Std Dev:    {df['security_gpa'].std():.1f}%")
    
    # Grade Distribution
    def assign_grade(gpa):
        if gpa >= 90: return 'A'
        elif gpa >= 80: return 'B'
        elif gpa >= 70: return 'C'
        elif gpa >= 60: return 'D'
        else: return 'F'
    
    df['letter_grade'] = df['security_gpa'].apply(assign_grade)
    grade_counts = df['letter_grade'].value_counts()
    
    print("\n📊 LETTER GRADE DISTRIBUTION")
    print("-" * 60)
    for grade in ['A', 'B', 'C', 'D', 'F']:
        count = grade_counts.get(grade, 0)
        pct = (count / len(df)) * 100
        print(f"Grade {grade}: {count:3d} sites ({pct:5.1f}%)")
    
    # 8. Key Insights Summary
    print("\n" + "=" * 60)
    print("KEY INSIGHTS FROM YOUR PILOT DATA")
    print("=" * 60)
    
    most_common = max(adoption_rates, key=adoption_rates.get)
    least_common = min(adoption_rates, key=adoption_rates.get)
    
    print(f"\n✓ Most adopted header: {most_common}")
    print(f"  ({adoption_rates[most_common]:.1f}% of sites)")
    print(f"\n✗ Least adopted header: {least_common}")
    print(f"  ({adoption_rates[least_common]:.1f}% of sites)")
    print(f"\n⚠️  {len(zero_scores)} sites ({(len(zero_scores)/len(df))*100:.1f}%) are completely unprotected")
    print(f"🏆 {len(top_performers)} sites ({(len(top_performers)/len(df))*100:.1f}%) have strong security (7+/10)")
    
    print("\n" + "=" * 60)

if __name__ == "__main__":
    advanced_analysis()